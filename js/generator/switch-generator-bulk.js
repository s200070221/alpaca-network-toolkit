// switch-generator-bulk.js — 產生前安全稽核、設定對比、批量產生與 ZIP、文件產生、自動化腳本與下載（RV18-3 由 app.js 依原順序切出）
// ── 產生前安全稽核預覽（2026-09-23 新增，任務1）──────────────────────────
// 純函式 analyzeGeneratorAudit()/computeGeneratorAuditHealth() 定義於
// switch-generator-validate.js；此處僅負責收集目前表單、呼叫純函式、渲染結果，UI 風格比照
// switch_analyzer 既有 #sw-health-section／_doSwitchHealthCheck()（首次「執行」，之後變
// 「重新檢查」的按鈕互動模式）。不驗證表單（不呼叫 validateForm()），純粹是產生設定前的
// 自我檢查小工具，按下後也不影響既有「產生設定」流程。
function _doGeneratorAuditCheck(){
  const model=collectModel();
  const btn=document.getElementById('gen-audit-btn');
  if(btn)btn.textContent=tr('btn.auditPreviewRecheck');
  const res=computeGeneratorAuditHealth(model);
  const sevColors={crit:'var(--red)',warn:'var(--yellow)',info:'var(--accent)'};
  const sevIcon={crit:'🔴',warn:'🟡',info:'🔵'};
  let h=`<div style="display:flex;align-items:center;gap:14px;margin-bottom:12px">
    <div style="font-size:48px;font-weight:700;color:${res.gradeColor};line-height:1">${res.grade}</div>
    <div><div style="font-size:13px;color:var(--text-dim)">${esc(tr('genaudit.title'))}</div>
    <div style="font-size:20px;font-weight:600;color:${res.gradeColor}">${res.score} / 100</div></div>
  </div>`;
  if(!res.issues.length){
    h+=`<div style="color:var(--green);font-size:13px">${esc(tr('genaudit.ok'))}</div>`;
  }else{
    h+=res.issues.map(i=>`<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;padding:6px 10px;background:var(--surface2);border-radius:6px;border-left:3px solid ${sevColors[i.sev]||'var(--border)'}">
      <span style="font-size:14px">${sevIcon[i.sev]||''}</span>
      <span style="font-size:13px;color:var(--text)">${esc(i.label)}</span>
      <span style="margin-left:auto;font-size:12px;color:var(--text-dim)">${i.count}${i.capped?` <span title="${escapeHtml(tr('genaudit.capped_tip'))}">(${escapeHtml(tr('genaudit.capped_mark'))})</span>`:''}</span>
    </div>`).join('');
  }
  // 基礎服務提醒（MK）：不計分，列在分數下方
  const rem=analyzeGeneratorReminders(model);
  if(rem.length){
    h+=`<div style="margin-top:12px;font-size:13px;font-weight:600;color:var(--text)">${esc(tr('genaudit.reminder_title'))}</div>`
      +rem.map(r=>`<div class="gen-reminder" data-id="${escAttr(r.id)}" style="margin-top:6px;padding:6px 10px;background:var(--surface2);border-radius:6px;border-left:3px solid var(--border)">
      <div style="font-size:13px;color:var(--text)">💡 ${esc(r.text)}</div>${r.cmds.length?`<div style="font-size:11px;color:var(--text-dim);margin-top:4px">${esc(tr('genaudit.reminder_example'))}</div><pre style="margin:2px 0 0;font-size:11px;white-space:pre-wrap">${esc(r.cmds.join('\n'))}</pre>`:''}
    </div>`).join('');
  }
  const el=document.getElementById('gen-audit-result');
  if(el)el.innerHTML=h;
}

// ── 設定對比功能 ──────────────────────────────────────────────────
function toggleDiffCard(){
  const card=document.getElementById('diff-card');
  card.style.display=card.style.display==='none'?'block':'none';
  if(card.style.display==='block'){
    window.scrollTo({top:card.offsetTop-100,behavior:'smooth'});
  }
}

function performDiff(){
  const oldFile=document.getElementById('diff-old-file').files[0];
  const newFile=document.getElementById('diff-new-file').files[0];

  if(!oldFile||!newFile){
    alert(tr('diff.uploadBothAlert'));
    return;
  }

  Promise.all([oldFile.text(),newFile.text()]).then(([oldText,newText])=>{
    const oldLines=oldText.split('\n');
    const newLines=newText.split('\n');
    ToolkitData.renderDiff(document.getElementById('diff-result'),ToolkitData.computeDiff(oldLines,newLines),tr);  // 共用 toolkit-data.js
  });
}



function escapeHtml(text){
  const div=document.createElement('div');
  div.textContent=text;
  return div.innerHTML;
}

// ── 批量設定產生功能 ────────────────────────────────────────────
window.bulkConfigs={}; // 存儲已生成的配置
window.bulkExtra=new Set(); // bulkConfigs 中的附加檔（_delta.txt／_change_plan.md），清單不算台數（續220）

function toggleBulkCard(){
  const card=document.getElementById('bulk-card');
  card.style.display=card.style.display==='none'?'block':'none';
  if(card.style.display==='block'){
    window.scrollTo({top:card.offsetTop-100,behavior:'smooth'});
  }
}

// 交接來的 parsed 套到表單（單台交接與拓樸設計頁批次共用，XN218）：item＝{parsed,vendor,deviceModel}
function applyHandoffModel(item){
  const p=item.parsed, v=item.vendor||p.vendor;
  if(v==='nxos')normalizeNXOSInterfaceVlans(p);
  applyParsedConfigToForm(p,buildAnalyzerFnsAdapter(p),'',v,v==='nxos'?'cisco_nxos':v);
  // 拓樸設計頁（XN202）帶來的型號：在型號選單中才選取，並勾「保留目前介面表」，只標記型號、不重建已帶入的介面
  if(typeof item.deviceModel==='string'&&item.deviceModel){
    const dmSel=document.getElementById('device-model');
    if(dmSel&&Array.prototype.some.call(dmSel.options,o=>o.value===item.deviceModel)){
      const keepBox=document.getElementById('device-model-keep');
      if(keepBox)keepBox.checked=true;
      dmSel.value=item.deviceModel;
      applyDeviceModel();
    }
  }
}
// 批量結果畫面（CSV 批次與設計頁送來共用）：status 與標題存成函式，切換語言時 renderBulkView() 重繪
let _bulkView=null;
function showBulkView(title,results,cur){ _bulkView={title,results,cur:cur==null?-1:cur}; renderBulkView(); document.getElementById('bulk-result').style.display='block'; }
function renderBulkView(){
  if(!_bulkView)return;
  const p=document.getElementById('bulk-progress'),l=document.getElementById('bulk-list');
  if(p)p.innerHTML=`<div style="color:var(--green);font-weight:600">${esc(_bulkView.title())}</div>`;
  // r.name／狀態內含 CSV 的 devicename／hostname／vendor，一律 esc()（r.color 為固定列舉值）
  // 設計批次（UX58）：有 item 的列可「在表單開啟」切換表單到該台，目前顯示的那台標「表單中」
  // 每列文字與按鈕分兩段（續223）：窄螢幕時按鈕整段換行，不把狀態文字拆開
  if(l)l.innerHTML=_bulkView.results.map((r,k)=>`<div style="color:${r.color};display:flex;flex-wrap:wrap;align-items:center;gap:2px 8px;margin:2px 0"><span data-bulk-text>${esc(r.name)} · ${esc(typeof r.status==='function'?r.status():r.status)}</span>`
    +(r.item?(k===_bulkView.cur?`<span><b data-bulk-cur style="color:var(--text-dim,#64748b)">${esc(tr('bulk.in_form'))}</b> <button type="button" class="btn btn-sm" data-bulk-save="${k}" title="${esc(tr('bulk.save_form_tip'))}" style="font-size:11px;padding:1px 8px">${esc(tr('bulk.save_form'))}</button></span>`:`<span><button type="button" class="btn btn-sm" data-bulk-open="${k}" style="font-size:11px;padding:1px 8px">${esc(tr('bulk.open_form'))}</button></span>`):'')+'</div>').join('');
  if(l&&!l.dataset.bulkOpenBound){
    l.dataset.bulkOpenBound='1';
    l.addEventListener('click',e=>{ const b=e.target.closest('[data-bulk-open]'),w=e.target.closest('[data-bulk-save]'); if(b)bulkOpenInForm(+b.getAttribute('data-bulk-open')); else if(w)bulkSaveFromForm(+w.getAttribute('data-bulk-save')); });
  }
}
// 把批次中的某一台套回表單（UX58）：比照 genBatchFromDesign() 結尾，「本次變更」以這台為基準
function bulkOpenInForm(k){
  const r=_bulkView&&_bulkView.results[k];
  if(!r||!r.item)return;
  // 寫回過的那台（續223）：載入寫回時的表單內容，不回到原始設計
  if(r.formModel)bulkApplyFormModel(JSON.parse(JSON.stringify(r.formModel)));
  else applyHandoffModel(JSON.parse(JSON.stringify(r.item)));
  if(r.formModel)document.getElementById('output').value=window.bulkConfigs[r.file]||'';   // applyModelToForm 不會重新產生
  const cur=(document.getElementById('output')||{}).value||'';
  renderSessionDiff(null,cur);_lastGeneratedCfg=cur;
  _bulkView.cur=k; renderBulkView();
  const out=document.getElementById('output');
  if(out&&out.scrollIntoView)out.scrollIntoView({block:'center'});
}
// collectModel() 的內容套回表單（applyModelToForm 不處理型號選單，另外比照 applyHandoffModel 選取並保留介面表）
function bulkApplyFormModel(m){
  applyModelToForm(m);
  if(typeof updateDeviceModelOptions==='function')updateDeviceModelOptions();
  const dmSel=document.getElementById('device-model');
  if(m.deviceModel&&dmSel&&Array.prototype.some.call(dmSel.options,o=>o.value===m.deviceModel)){
    const keepBox=document.getElementById('device-model-keep');
    if(keepBox)keepBox.checked=true;
    dmSel.value=m.deviceModel;
  }
}
// 讀回驗證的對象：有設定檔且不是 SONiC 的 config_db.json（批次產生與寫回共用，續223）
const rbTargets=list=>list.filter(r=>r.file&&!/\.json$/.test(r.file));
// 把表單寫回批次（XN233）：表單目前內容重算這台的設定／增量指令／計畫書，覆寫 bulkConfigs 對應檔案並重新讀回驗證。
// 讀回仍與設計的串接埠比對，修改偏離設計時會列出差異
function bulkSaveFromForm(k){
  const r=_bulkView&&_bulkView.results[k];
  if(!r||!r.item||k!==_bulkView.cur)return false;
  const m=collectModel();
  r.formModel=JSON.parse(JSON.stringify(m));
  r.rb=null;
  bulkBuildOne(r,m,r.oldModel||null,r.item);
  r.edited=true;
  // 產生結果框顯示寫回的內容，「本次變更」比對開啟時與寫回後
  const out=document.getElementById('output'),cfg=window.bulkConfigs[r.file]||'';
  if(out){renderSessionDiff(out.value,cfg);out.value=cfg;_lastGeneratedCfg=cfg;}
  renderBulkView();
  designReadback(rbTargets([r]));
  return true;
}
// 讀回驗證（XN225）：把產生結果交給交換器分析頁解析（隱藏 iframe，swAnalyzerFrame），與設計的串接埠比對；
// 不擋畫面，完成後重繪批量清單。單檔版或找不到分析頁時標「無法讀回」，不算失敗
function rbNote(rb){
  if(!rb)return '';
  if(rb==='pending')return ' · '+tr('bulk.rb_pending');
  if(rb.error)return ' · '+tr('bulk.rb_na');
  if(rb.ok)return ' · ✅ '+tr('bulk.rb_ok');
  return ' · ⚠ '+tr('bulk.rb_bad').replace('{n}',rb.diffs.length)+tkColon()+rb.diffs.slice(0,5).map(d=>`${d.iface} ${tr('bulk.rb_f_'+d.field)}${d.want||d.got?` ${d.want||'—'}→${d.got||'—'}`:''}`).join(tr('bulk.list_sep'))+(rb.diffs.length>5?'…':'');
}
function designReadback(list){
  if(!list.length||typeof swAnalyzerFrame!=='function')return;
  list.forEach(r=>{r.rb='pending';});
  renderBulkView();
  swAnalyzerFrame('_naSwParse','_naSwParseResult',list.map(r=>({text:window.bulkConfigs[r.file]||''})),30000).then(out=>{
    out.forEach((o,k)=>{ list[k].rb=o&&o.parsed?designReadbackDiff(list[k].expected,o.parsed):{error:true}; });
    renderBulkView();
  });
}
// 拓樸設計頁「全部送到產生器」（XN218）：逐台套到表單、檢查並產生，放進批量結果（沿用 downloadBulkZip()），
// 完成後表單載回第一台。items 來自一次性交接 key _netAnalyzer_swParsedBatch
// 施工總表（XN228）：設計頁交接的 workOrder 只收要拉／要拆的線（設備名稱、埠、線材編號、速率、媒介），逐欄限制長度與格式
const WO_OPS=['add','del'];
// 光模組規格（XN305）：「速率 外殼」，例如 10G SFP+；其他內容一律清成空字串
const WO_OPTIC_RE=/^\d+(?:\.\d+)?G (?:QSFP-DD|Q?SFP(?:\+|28|56|112)?|OSFP|\?)$/;
const WO_EV_KINDS=['linkFlap','errDisable','poeFault','macFlap','nacAuthFail'];   // 與設計頁 EV_KINDS 相同（XN235）
function cleanWorkOrder(wo){
  if(!wo||typeof wo!=='object'||!Array.isArray(wo.cables))return null;
  const str=(v,n)=>String(v==null?'':v).replace(/[\r\n]/g,' ').slice(0,n);
  const end=e=>({host:str(e&&e.host,64),port:str(e&&e.port,64)});
  // 不穩定接線（XN235）：設計頁依 log 埠事件整理，類別只收 \w{1,32}、次數非負整數，最多 50 條
  const unstable=(Array.isArray(wo.unstable)?wo.unstable:[]).slice(0,50).filter(u=>u&&typeof u==='object'&&Array.isArray(u.kinds)).map(u=>({a:end(u.a),b:end(u.b),
    kinds:u.kinds.slice(0,5).map(String).filter(k=>/^\w{1,32}$/.test(k)),count:Math.max(0,Math.floor(Number(u.count))||0)})).filter(u=>u.a.host&&u.b.host&&u.kinds.length);
  // 光模組備品比例（XN310）：設計頁的 optSpare，1～100 的整數才收
  const sr=Number(wo.spareRate),spareRate=Number.isInteger(sr)&&sr>=1&&sr<=100?sr:0;
  return {spareRate,cables:wo.cables.slice(0,500).filter(c=>c&&WO_OPS.includes(c.op)&&/^C\d{3,4}$/.test(String(c.id))).map(c=>{const o=c.optics&&typeof c.optics==='object'?c.optics:{},opt=v=>(typeof v==='string'&&WO_OPTIC_RE.test(v)?v:'');return {op:c.op,id:String(c.id),a:end(c.a),b:end(c.b),speed:str(c.speed,16),optics:{a:opt(o.a),b:opt(o.b)}};}),unstable};
}
// 施工包附設計檔（XN234）：只收設計頁 buildDesign() 的 JSON（format alpaca-design、≤2MB），重新排版後放進 ZIP
const BULK_DESIGN_MAX=2000000, BULK_DESIGN_FILE='topology-design.json';
function cleanDesignText(t){
  if(typeof t!=='string'||!t||t.length>BULK_DESIGN_MAX)return null;
  try{ const o=JSON.parse(t); return o&&typeof o==='object'&&o.format==='alpaca-design'&&Array.isArray(o.devices)?JSON.stringify(o,null,2):null; }catch(e){ return null; }
}
function woOpticBuy(wo){
  const m=new Map();
  (wo.cables||[]).filter(c=>c.op==='add').forEach(c=>[c.optics.a,c.optics.b].filter(Boolean).forEach(x=>m.set(x,(m.get(x)||0)+1)));
  return [...m].map(([spec,n])=>({spec,n,spare:Math.ceil(n*(wo.spareRate||0)/100)})).sort((a,b)=>(parseFloat(b.spec)||0)-(parseFloat(a.spec)||0)||(a.spec<b.spec?-1:1));
}
// WORK_ORDER.md：①要拉／要拆的線 ②每台檔案與增量驗證、讀回結論（下載當下的狀態文字）③建議施工順序
function buildWorkOrderMd(wo,results,files){
  const L=[`# ${tr('bulk.wo_title')}`,'',`- ${tr('bulk.wo_generated')}: ${new Date().toISOString()}`,'',`## 1. ${tr('bulk.wo_cables')}`,''];
  if(wo.cables.length){
    L.push(`| ${tr('bulk.wo_col_op')} | ${tr('bulk.wo_col_id')} | A | B | ${tr('bulk.wo_col_speed')} | ${tr('bulk.wo_col_optics')} |`,'|---|---|---|---|---|---|');
    const opt=c=>[c.optics.a&&'A '+c.optics.a,c.optics.b&&'B '+c.optics.b].filter(Boolean).join(' / ')||'-';
    wo.cables.forEach(c=>L.push(`| ${tr('bulk.wo_op_'+c.op)} | ${_mdCell(c.id)} | ${_mdCell(c.a.host+' '+c.a.port)} | ${_mdCell(c.b.host+' '+c.b.port)} | ${_mdCell(c.speed||'-')} | ${_mdCell(opt(c))} |`));
  }else L.push(tr('bulk.wo_no_cables'));
  // 光模組採購（XN310）：要拉的線兩端的光模組依規格彙總，備品＝ceil(需求×比例÷100)
  const buy=woOpticBuy(wo);
  if(buy.length){
    L.push('',`### ${tr('bulk.wo_optbuy').replace('{rate}',wo.spareRate||0)}`,'',`| ${tr('bulk.wo_col_spec')} | ${tr('bulk.wo_col_need')} | ${tr('bulk.wo_col_spare')} | ${tr('bulk.wo_col_total')} |`,'|---|---|---|---|');
    buy.forEach(x=>L.push(`| ${_mdCell(x.spec)} | ${x.n} | ${x.spare} | ${x.n+x.spare} |`));
  }
  L.push('',`## 2. ${tr('bulk.wo_devices')}`,'',`| ${tr('bulk.wo_col_dev')} | ${tr('bulk.wo_col_files')} | ${tr('bulk.wo_col_status')} |`,'|---|---|---|');
  results.forEach(r=>{
    const base=sanitizeZipEntryName(r.name);
    const fl=files.filter(f=>f===r.file||f.startsWith(base+'_')).join(', ');
    L.push(`| ${_mdCell(r.name)} | ${_mdCell(fl||'-')} | ${_mdCell(typeof r.status==='function'?r.status():r.status)} |`);
  });
  if(window.bulkDesign)L.push('',tr('bulk.wo_design').replace('{file}',BULK_DESIGN_FILE));
  L.push('',`## 3. ${tr('bulk.wo_steps')}`,'',...[1,2,3,4].map(i=>`${i}. ${tr('bulk.wo_step'+i)}`),'');
  // 有 log 埠事件的接線（XN235）：標出是否為本次要拆的線，建議施工時一併檢查線材與光模組
  const us=wo.unstable||[];
  if(us.length){
    const key=(a,b)=>[a.host+'|'+a.port,b.host+'|'+b.port].map(x=>x.toLowerCase()).sort().join('~');
    const del=new Set(wo.cables.filter(c=>c.op==='del').map(c=>key(c.a,c.b)));
    const kind=k=>WO_EV_KINDS.includes(k)?tr('bulk.wo_evk_'+k):k;
    L.push(`## 4. ${tr('bulk.wo_unstable')}`,'',tr('bulk.wo_ev_hint'),'',`| A | B | ${tr('bulk.wo_col_ev')} | ${tr('bulk.wo_col_count')} | ${tr('bulk.wo_col_op')} |`,'|---|---|---|---|---|');
    us.forEach(u=>L.push(`| ${_mdCell(u.a.host+' '+u.a.port)} | ${_mdCell(u.b.host+' '+u.b.port)} | ${_mdCell(u.kinds.map(kind).join(tr('bulk.list_sep')))} | ${u.count} | ${_mdCell(tr(del.has(key(u.a,u.b))?'bulk.wo_ev_del':'bulk.wo_ev_keep'))} |`));
    L.push('');
  }
  return L.join('\n');
}
// 設計批次的單台產生（XN233 抽出，genBatchFromDesign 與「把表單寫回批次」共用）：raw 為目前表單的 collectModel()，
// oldModel 有值時另產生增量指令與變更計畫書；設定 res.file／color／status，覆寫 bulkConfigs 中這台的檔案
function bulkBuildOne(res,raw,oldModel,it){
  const name=res.name,errs=validateForm().errors.length,model=withSviInterfaces(raw);
  const base=sanitizeZipEntryName(name),fname=base+(model.vendor==='sonic'?'_config_db.json':'.cfg');
  if(res.file&&res.file!==fname)delete window.bulkConfigs[res.file];
  [base+'_delta.txt',base+'_change_plan.md'].forEach(f=>{delete window.bulkConfigs[f];window.bulkExtra.delete(f);});
  res.file=fname;
  window.bulkConfigs[fname]=assembleConfigFor(model);
  let deltaNote=()=>'';
  if(oldModel){
    // 換廠牌時新舊模型的介面名稱與語法都不同，增量指令沒有意義：只給完整設定（續217）
    const ov=String(it.oldParsed&&it.oldParsed.vendor||'');
    if(ov&&ov!==String(it.parsed&&it.parsed.vendor||raw.vendor)){ deltaNote=()=>' — '+tr('bulk.delta_vendor').replace('{old}',ov).replace('{new}',raw.vendor); }
    else if(raw.vendor==='cisco'||raw.vendor==='comware'){
      const r=buildIncrementalCommands(oldModel,raw,raw.vendor),v=verifyDelta(oldModel,raw,raw.vendor);
      const lines=String(r.text||'').split('\n').filter(l=>l.trim()&&!/^\s*[!#]/.test(l)).length;
      if(r.text){
        const dn=base+'_delta.txt',pn=base+'_change_plan.md';
        window.bulkConfigs[dn]=r.text; window.bulkExtra.add(dn);
        // 變更計畫書（XN228，沿用 buildChangePlan：風險、驗證與回復指令）
        try{window.bulkConfigs[pn]=buildChangePlan(oldModel,raw,raw.vendor).text; window.bulkExtra.add(pn);}catch(e){/* 計畫書失敗不影響設定與增量指令 */}
      }
      deltaNote=()=>' — '+(!r.text?tr('bulk.delta_none'):(v.ok?tr('bulk.delta_ok'):tr('bulk.delta_bad').replace('{n}',v.diffs.length)).replace('{lines}',lines))
        +(v.uncovered.length?' · '+tr('bulk.delta_uncovered').replace('{list}',v.uncovered.join(tr('bulk.list_sep'))):'');
    }else deltaNote=()=>' — '+tr('bulk.delta_full');
  }
  res.color=errs?'var(--yellow)':'var(--green)';
  // 廠牌用選單上的名稱（UX58），不重複主機名稱；寫回過的標「已依表單修改」
  const vl=(document.querySelector('#vendor option[value="'+model.vendor+'"]')||{}).textContent||model.vendor;
  res.status=()=>(errs?tr('bulk.design_err').replace('{n}',errs):`✅ ${vl}`)+(res.edited?' · '+tr('bulk.edited'):'')+deltaNote()+rbNote(res.rb);
  return res;
}
function genBatchFromDesign(items,workOrder,design){
  const clone=x=>JSON.parse(JSON.stringify(x));
  window.bulkConfigs={}; window.bulkGold={}; window.bulkExtra=new Set();
  window.bulkDesign=cleanDesignText(design);
  const results=[];
  const isDelta=items.some(it=>it.oldParsed&&typeof it.oldParsed==='object');
  window.bulkWorkOrder=isDelta?cleanWorkOrder(workOrder):null;
  items.forEach(it=>{
    const name=String(it.name||'device');
    try{
      // 設計版本差異（XN224）：先套舊版取得表單模型，再套新版；Cisco／Comware 另產生增量指令並自我驗證
      let oldModel=null;
      if(it.oldParsed&&typeof it.oldParsed==='object'){
        applyHandoffModel(Object.assign(clone(it),{parsed:clone(it.oldParsed)}));
        oldModel=JSON.parse(JSON.stringify(collectModel()));
      }
      applyHandoffModel(clone(it));
      const res={name,expected:it.parsed,rb:null,item:clone(it),oldModel};
      bulkBuildOne(res,collectModel(),oldModel,it);
      results.push(res);
    }catch(e){
      results.push({name,status:()=>tr('msg.bulkGenerateFailed').replace('{error}',e.message),color:'var(--red)'});
    }
  });
  applyHandoffModel(clone(items[0]));
  const card=document.getElementById('bulk-card');
  if(card)card.style.display='block';
  const n=results.filter(r=>r.color!=='var(--red)').length;   // 台數（增量模式另有 _delta.txt，不能用檔案數）
  // 標題的「表單目前顯示」跟著在表單開啟的那台（UX58）
  const host=()=>String((results[_bulkView&&_bulkView.cur>=0?_bulkView.cur:0]||{}).name||items[0].name||'');
  showBulkView(()=>tr(isDelta?'bulk.from_design_delta':'bulk.from_design').replace('{n}',n).replace('{host}',host()),results,0);
  designReadback(rbTargets(results));
  // UX57：批次逐台套用時 generate() 會依精簡模式收合批量卡片，結果清單看不到——展開並捲到清單；
  // 「本次變更」差異的基準改成目前表單（原本是拿上一台設備的設定互比）
  if(card){card.classList.remove('folded');card.dataset.userOpen='1';card.dataset.userClosed='';if(card.firstElementChild)card.firstElementChild.setAttribute('aria-expanded','true');}
  const cur=(document.getElementById('output')||{}).value||'';
  renderSessionDiff(null,cur);_lastGeneratedCfg=cur;
  if(card)card.scrollIntoView({block:'start'});
  return results;
}

function showBulkTemplate(){
  alert(tr('msg.bulkTemplate'));
}

// 正規 CSV 單行解析（2026-09-01 新增，取代原本陽春的 line.split(',')）：支援雙引號欄位
// 與逸出雙引號（""→"），欄位內含逗號/引號時不會被誤切。不支援跨行欄位（多行 quoted field），
// 本工具批次匯入一列對應一台裝置，跨行欄位不符合既有 CSV 格式假設，故不處理。
function parseCSVLine(line){
  const out=[];
  let cur='',inQuotes=false;
  for(let i=0;i<line.length;i++){
    const ch=line[i];
    if(inQuotes){
      if(ch==='"'){
        if(line[i+1]==='"'){cur+='"';i++;}
        else inQuotes=false;
      }else cur+=ch;
    }else{
      if(ch==='"')inQuotes=true;
      else if(ch===','){out.push(cur);cur='';}
      else cur+=ch;
    }
  }
  out.push(cur);
  return out.map(s=>s.trim());
}

// 批次 CSV 可覆寫欄位（2026-09-01 擴充，lint／自我檢查功能2）：除既有 vendor/hostname 外，
// 新增 vlanId／vlanName（覆寫 VLAN 表格第一列）與 ifaceDesc（覆寫 Interface 表格第一列的
// 描述欄位）。**刻意不支援 mgmtIp／mgmtMask**——探勘確認多數廠牌的 Interface 表格本身無
// IP 輸入欄位（僅 VRRP 卡片的 SVI IP、SONiC 專屬 L3 介面卡片有 IP 概念，見 CLAUDE.md
// 「常用機種預設 Interface 清單」段落說明的既有架構限制），並非本輪查證疏漏，貿然加入
// 一個實際上寫不進任何表單欄位的「假欄位」會誤導使用者以為功能存在卻默默失效。
function downloadBulkSampleCSV(){
  const sample='devicename,vendor,hostname,vlanId,vlanName,ifaceDesc,aclTemplate,qosTemplate,securityTemplate\n'
    +'SW-SITE-A,cisco,SW-SITE-A-01,10,Site-A-Mgmt,Uplink-to-Core,,,\n'
    +'SW-SITE-B,comware,SW-SITE-B-01,20,Site-B-Mgmt,Uplink-to-Core,,,\n';
  downloadFile(sample,'bulk-template.csv','text/csv');
}

// 產生器 <select id="vendor"> 的合法值清單（見 switch-config-generator.html 廠牌下拉選單），
// 與 switch_analyzer detectVendor() 用的 'nxos' 不同（NX-OS 在此清單用 'cisco_nxos'）。
// processBulkCSV() 直接把 CSV 的 row.vendor 字串寫進這個 <select>.value，若字串對不上任何
// <option> 會讓 selectedIndex=-1、.value 讀回空字串，後續 collectModel().vendor==='' 沒有任何
// 分支match，會靜默落到最後的 else 分支輸出 Comware 格式（但畫面卻顯示「成功」），使用者完全
// 不會發現輸出的其實是錯誤廠牌的設定文字（2026-09-02 全功能審查發現）
const BULK_CSV_VALID_VENDORS=['comware','h3c','fortiswitch','aruba','cisco','cisco_nxos','juniper','dell-os10','arista','brocade','alcatel','extreme','procurve','routeros','ruijie','netgear','edgeswitch','sonic','planet'];
function processBulkCSV(){
  const file=document.getElementById('bulk-csv-file').files[0];
  if(!file){
    alert(tr('msg.bulkNoFile'));
    return;
  }

  file.text().then(csvText=>{
    const lines=csvText.trim().split('\n');
    if(lines.length<2){
      alert(tr('msg.bulkNeedHeaderRow'));
      return;
    }

    const headers=parseCSVLine(lines[0]).map(h=>h.trim().toLowerCase());
    const required=['devicename','vendor','hostname'];
    const hasRequired=required.every(r=>headers.includes(r));
    if(!hasRequired){
      alert(tr('msg.bulkMissingColumns').replace('{cols}',required.join(', ')));
      return;
    }
    // 選填覆寫欄位：CSV 表頭有出現才覆寫，未出現的欄位維持表單原值；不認得的表頭一律忽略
    // （不臆測欄位對應，見 downloadBulkSampleCSV() 上方註解說明可用欄位範圍）
    const hasVlanOverride=headers.includes('vlanid')||headers.includes('vlanname');
    const hasIfaceDescOverride=headers.includes('ifacedesc');
    // ACL/QoS/Security 範本套用（2026-09-15 新增）：直接覆寫 collectModel() 回傳物件的對應
    // 欄位（見下方迴圈內 model.acl/model.qos/model.security 賦值），不經過 DOM，不會有
    // vlanId/ifaceDesc 那種需要「暫存→改 DOM→collectModel→還原」才能避免 override 外溢到
    // 下一列的既有 bug 類型風險
    const hasAclTemplateOverride=headers.includes('acltemplate');
    const hasQosTemplateOverride=headers.includes('qostemplate');
    const hasSecurityTemplateOverride=headers.includes('securitytemplate');
    const sectionTemplatesForBulk=loadSectionTemplates();

    window.bulkConfigs={}; window.bulkWorkOrder=null; window.bulkExtra=new Set(); window.bulkDesign=null;
    // 黃金基準線（第二十六輪 SF）：每台產生後依 #gen-gold-rules 檢查，結果供清單與 manifest 使用
    window.bulkGold={};
    const goldRules=genGoldParseRules((document.getElementById('gen-gold-rules')||{}).value||'').rules;
    const results=[];
    const progressDiv=document.getElementById('bulk-progress');
    const listDiv=document.getElementById('bulk-list');

    // 批量處理前先快照原始表單狀態。原本 originalVendor/originalHostname 宣告在 for 迴圈
    // 內部（block-scoped const），迴圈結束後在外層讀取會直接拋 ReferenceError，導致下面的
    // 「恢復原始值」與完成訊息從未真正執行過；另外 updateModeOptions() 切到非 Comware 廠牌時
    // 會把 Hybrid 介面強制改成 Trunk，且事後只會補回下拉選單的 hybrid <option>、不會把
    // select 的實際選取值改回來，故一併快照每列 .i-mode 的原始值供事後手動復原
    const originalVendor=document.getElementById('vendor').value; // 原始選項（含 h3c），結束時原樣還原
    const originalHostname=document.getElementById('hostname').value;
    const originalModeValues=rowsOf('#iface-body tr').map(tr=>tr.querySelector('.i-mode')?.value);
    // vlanId/vlanName/ifaceDesc 覆寫僅作用於表格第一列（比照 vendor/hostname 單一表單欄位的
    // 覆寫慣例），快照供事後復原
    const vlanRow0=rowsOf('#vlan-body tr')[0];
    const ifaceRow0=rowsOf('#iface-body tr')[0];
    const originalVlanId=vlanRow0?.querySelector('.v-id')?.value;
    const originalVlanName=vlanRow0?.querySelector('.v-name')?.value;
    const originalIfaceDesc=ifaceRow0?.querySelector('.i-desc')?.value;

    progressDiv.innerHTML=`<div style="color:var(--accent);font-weight:600">${tr('msg.bulkProgress').replace('{current}','0').replace('{total}',lines.length-1)}</div>`;
    listDiv.innerHTML='';

    for(let i=1;i<lines.length;i++){
      if(!lines[i].trim())continue;

      const values=parseCSVLine(lines[i]);
      const row={};
      headers.forEach((h,idx)=>{
        row[h]=values[idx]||'';
      });

      if(!row.devicename||!row.vendor||!row.hostname){
        results.push({name:row.devicename,status:()=>tr('msg.bulkMissingFields'),color:'var(--red)'});
        continue;
      }
      if(!BULK_CSV_VALID_VENDORS.includes(row.vendor)){
        results.push({name:row.devicename,status:()=>tr('msg.bulkInvalidVendor').replace('{vendor}',row.vendor),color:'var(--red)'});
        continue;
      }
      // 批次產生不經過 validateForm()，每列自己的覆寫值另外檢查（規則同表單驗證），不合法時略過該列
      const bulkErrOf=()=>!/^[a-zA-Z0-9\-_]{1,32}$/.test(row.hostname)?tr('val.hostname_format')
        :(row.vlanname||'').includes('"')?'VLAN '+tr('val.no_dquote').replace('{item}',tr('val.field_name'))
        :(row.vlanname&&/\s/.test(row.vlanname)&&['juniper','extreme','brocade'].includes(row.vendor))?tr('val.vlan_name_space').replace('{id}',row.vlanid||originalVlanId||'').replace('{vendor}',row.vendor)
        :(row.ifacedesc||'').includes('"')?tr('val.no_dquote').replace('{item}','Description'):'';
      if(bulkErrOf()){
        results.push({name:row.devicename,status:bulkErrOf,color:'var(--red)'});
        continue;
      }

      // 產生設定：複製現有表單資料，改變 hostname 和 vendor（originalVendor/originalHostname
      // 已移到迴圈外快照，見上方說明）
      try{
        // 臨時改變表單值
        document.getElementById('vendor').value=row.vendor;
        document.getElementById('hostname').value=row.hostname;

        // 觸發廠牌變更（更新模式選項等）
        updateModeOptions();

        // 選填欄位覆寫（僅 CSV 表頭有出現的欄位才覆寫，套用到表格第一列）。每列開始前先重置
        // 回原始表單快照值，再套用該列自己的覆寫——否則某一列的儲存格留空（沿用原表單值的
        // 正常用法）時，DOM 欄位會維持「前一列」寫入的值而非原始值，導致覆寫外溢到後續列
        // （2026-09-02 審查發現）
        if(hasVlanOverride&&vlanRow0){
          vlanRow0.querySelector('.v-id').value=row.vlanid||originalVlanId||'';
          vlanRow0.querySelector('.v-name').value=row.vlanname||originalVlanName||'';
        }
        if(hasIfaceDescOverride&&ifaceRow0){
          ifaceRow0.querySelector('.i-desc').value=row.ifacedesc||originalIfaceDesc||'';
        }

        // 產生配置（withSviInterfaces() 說明見 generate()）
        const model=withSviInterfaces(collectModel());
        if(hasAclTemplateOverride&&row.acltemplate){
          const t=sectionTemplatesForBulk[row.acltemplate];
          if(t&&t.kind==='acl')model.acl=t.data;
        }
        if(hasQosTemplateOverride&&row.qostemplate){
          const t=sectionTemplatesForBulk[row.qostemplate];
          if(t&&t.kind==='qos')model.qos=t.data;
        }
        if(hasSecurityTemplateOverride&&row.securitytemplate){
          const t=sectionTemplatesForBulk[row.securitytemplate];
          if(t&&t.kind==='security')model.security=t.data;
        }
        const cfg=assembleConfigFor(model);

        // SONiC 輸出為 config_db.json，比照單台下載的副檔名（2026-10-16）
        const fname=sanitizeZipEntryName(row.devicename)+(model.vendor==='sonic'?'_config_db.json':'.cfg');
        window.bulkConfigs[fname]=cfg;
        let goldFail=0,failed=[];
        if(goldRules.length){
          const res=genGoldCheckRules(cfg,goldRules);
          failed=goldRules.filter((r,k)=>!res[k].ok).map(r=>r.label);
          goldFail=failed.length;
          window.bulkGold[fname]={fail:goldFail,total:goldRules.length,labels:failed};
        }
        const goldNote=()=>goldRules.length?' — '+tr('genGold.bulk_note').replace('{fail}',goldFail).replace('{total}',goldRules.length)+(goldFail?tkColon()+failed.join(tkSep()):''):'';
        results.push({
          name:row.devicename,
          status:()=>`✅ ${row.hostname} (${row.vendor})${goldNote()}`,
          color:goldFail?'var(--yellow)':'var(--green)'
        });
      }catch(e){
        results.push({
          name:row.devicename,
          status:()=>tr('msg.bulkGenerateFailed').replace('{error}',e.message),
          color:'var(--red)'
        });
      }

      progressDiv.innerHTML=`<div style="color:var(--accent);font-weight:600">${tr('msg.bulkProgress').replace('{current}',i).replace('{total}',lines.length-1)}</div>`;
    }

    // 恢復原始值：vendor/hostname 需先復原，updateModeOptions() 才會依原本廠牌正確處理
    // hybrid 選項的顯示/隱藏；接著手動把每列 .i-mode 的實際選取值復原成快照的原始值，因為
    // updateModeOptions() 本身只會補回 hybrid <option>，不會把 select 的值改回 hybrid
    document.getElementById('vendor').value=originalVendor;
    document.getElementById('hostname').value=originalHostname;
    updateModeOptions();
    rowsOf('#iface-body tr').forEach((tr,idx)=>{
      const sel=tr.querySelector('.i-mode');
      if(sel&&originalModeValues[idx]!==undefined)sel.value=originalModeValues[idx];
    });
    if(vlanRow0){
      if(originalVlanId!==undefined)vlanRow0.querySelector('.v-id').value=originalVlanId;
      if(originalVlanName!==undefined)vlanRow0.querySelector('.v-name').value=originalVlanName;
    }
    if(ifaceRow0&&originalIfaceDesc!==undefined)ifaceRow0.querySelector('.i-desc').value=originalIfaceDesc;

    // 顯示結果
    const count=Object.keys(window.bulkConfigs).length;
    showBulkView(()=>tr('msg.bulkDone').replace('{count}',count),results);
  });
}

// 2026-09 資安審查修復：CSV 儲存格若以 =/+/-/@ 開頭，Excel/Sheets 開啟時會當成公式執行
// （devicename 來自使用者上傳的批次 CSV，非本工具自己產生的可信內容）；補上開頭字元中和——
// 命中時前綴一個單引號強制視為純文字，Excel 顯示時會自動隱藏這個前綴單引號。
// 實作在 toolkit-common.js tkCsvCell()（RV21，各工具共用）
const csvCell = tkCsvCell;
// 2026-09（續）資安審查修復（Zip Slip）：devicename 同樣來自使用者上傳的批次 CSV，且完全不
// 經過任何 <input> 元素（不像 hostname/介面描述等欄位天生受瀏覽器 value 消毒演算法保護），
// 直接被當成 window.bulkConfigs 的鍵、最終寫入 ZIP 壓縮檔的項目名稱（見 createZip()（toolkit-data.js））。若不清理，惡意 CSV 內容如 "../../evil" 會讓下載的 ZIP 內含路徑穿越項目名稱，
// 使用者日後用較舊/未防護的解壓工具解壓縮時可能寫出到預期目錄之外——清理路徑分隔符號與連續
// 句點，取代成底線，避免任何巡遊可能
// 批次／Ansible 匯出 ZIP：files 為 {檔名: 內容}，另附 manifest.csv；寫入器在共用 toolkit-data.js
function createZip(files,manifestContent){
  return ToolkitData.createZip(Object.entries({...files,'manifest.csv':manifestContent}).map(([name,text])=>({name,text})));
}
function sanitizeZipEntryName(name){
  return String(name==null?'':name)
    .replace(/[\\/]+/g,'_')
    .replace(/\.\.+/g,'_')
    .replace(/^[.\s]+|[.\s]+$/g,'') || 'device';
}
// 批次 ZIP 清單（續220 抽出）：台數與逐列只算設定檔，增量指令與變更計畫書另列一段
function buildBulkManifest(configs,extra,gold,timeText){
  const isExtra=n=>!!(extra&&extra.has(n)),names=Object.keys(configs),main=names.filter(n=>!isExtra(n)),ext=names.filter(isExtra);
  gold=gold||{};
  const hasGold=Object.keys(gold).length>0;
  let m=tr('msg.bulkManifestTitle')+'\n';
  m+=tr('msg.bulkManifestTimestamp').replace('{time}',timeText)+'\n';
  m+=tr('msg.bulkManifestCount').replace('{count}',main.length)+'\n\n';
  m+=tr('msg.bulkManifestHeader')+(hasGold?','+tr('genGold.manifest_col'):'')+'\n';
  main.forEach(name=>{ m+=`${csvCell(name)},${configs[name].split('\n').length}${hasGold?','+(gold[name]?gold[name].fail+'/'+gold[name].total:''):''}\n`; });
  if(ext.length){
    m+='\n'+tr('msg.bulkManifestExtra').replace('{n}',ext.length)+'\n'+tr('msg.bulkManifestHeader')+'\n';
    ext.forEach(name=>{ m+=`${csvCell(name)},${configs[name].split('\n').length}\n`; });
  }
  return m;
}
function downloadBulkZip(){
  if(Object.keys(window.bulkConfigs).length===0){
    alert(tr('msg.bulkNothingToDownload'));
    return;
  }

  const timestamp=new Date().toISOString().replace(/[:\-]/g,'').slice(0,14);
  const manifest=buildBulkManifest(window.bulkConfigs,window.bulkExtra,window.bulkGold,new Date().toLocaleString(tkLocale()));

  // 使用純 JavaScript 建立 ZIP（未壓縮格式，相容所有解壓工具）
  // 設計差異批次另附施工總表（XN228）：每次下載依當下的驗證與讀回結論重新產生
  const files=Object.assign({},window.bulkConfigs);
  if(window.bulkWorkOrder&&_bulkView)files['WORK_ORDER.md']=buildWorkOrderMd(window.bulkWorkOrder,_bulkView.results,Object.keys(window.bulkConfigs));
  if(window.bulkDesign)files[BULK_DESIGN_FILE]=window.bulkDesign;
  const zipBuffer=createZip(files,manifest);
  downloadFile(zipBuffer,`switch-configs_${timestamp}.zip`,'application/zip');
}

// 純 JavaScript ZIP 生成（未壓縮格式，Uint8Array/DataView 二進位安全寫法，
// 移植自 config_anonymizer 的 makeZip()：舊版用 String.fromCharCode 拼字串
// 再 TextEncoder 編碼，byte 值 ≥128 時會被誤當 UTF-8 多位元組編碼，導致中央
// 目錄位移損毀；CRC-32 也原本恆為 0，一併修正為真正計算）
// crc32()／ZIP 寫入器在共用 toolkit-data.js（RV16）

// 純 JavaScript 文件下載（不依賴外部庫）
function downloadFile(data,filename,mimeType='application/octet-stream'){
  let dataUrl;

  if(data instanceof Uint8Array){
    // 二進制數據轉為 Data URL
    let binary='';
    for(let i=0;i<data.length;i++){
      binary+=String.fromCharCode(data[i]);
    }
    dataUrl='data:'+mimeType+';base64,'+btoa(binary);
  }else{
    // 文本數據
    dataUrl='data:'+mimeType+';charset=utf-8,'+encodeURIComponent(data);
  }

  // 建立下載連結
  const link=document.createElement('a');
  link.href=dataUrl;
  link.download=filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
}

// ── 文檔自動生成功能 ────────────────────────────────────────────
function showDocExportOptions(){
  const choice=prompt(`${tr('doc.chooseFormat')}${tkColon()}\n1. ${tr('btn.downloadTxt')} (.txt)\n2. ${tr('btn.downloadWord')} (.docx)\n3. ${tr('btn.downloadJson')} (.json)\n\n${tr('doc.enterChoice')}${tkColon()}`,'1');
  if(!choice)return;

  if(choice==='1'){
    generateDocumentationAsText();
  }else if(choice==='2'){
    if(!window.docx){
      alert(tr('doc.wordError'));
      return;
    }
    generateDocumentationAsDocx();
  }else if(choice==='3'){
    generateDocumentationAsJSON();
  }else{
    alert(tr('doc.invalidChoice'));
  }
}

function buildDocData(){
  const model=collectModel();
  const docData={
    title:tr('doc.title'),
    device:{
      hostname:model.sysname||'Unknown',
      vendor:model.vendor||'N/A',
      generatedTime:new Date().toLocaleString(tkLocale(_lang)),
      disclaimer:tr('doc.disclaimerText')
    },
    sections:[]
  };

  // 1. VLAN 規劃表
  if(model.vlans.length>0){
    docData.sections.push({
      title:tr('doc.vlanTitle'),
      type:'table',
      columns:[tr('col.vlanId'),tr('col.vlanName'),tr('col.remark')],
      rows:model.vlans.map(v=>[v.id||'N/A',v.name||'N/A',''])
    });
  }

  // 2. Interface 配置表
  if(model.interfaces.length>0){
    docData.sections.push({
      title:tr('doc.ifaceTitle'),
      type:'table',
      columns:[tr('col.ifName'),tr('col.ifMode'),tr('col.ifVlan'),tr('col.ifDesc')],
      rows:model.interfaces.map(i=>[
        i.name||'N/A',
        i.mode||'N/A',
        i.mode==='access'?i.accessVlan:(i.trunkVlans||'N/A'),
        i.desc||''
      ])
    });
  }

  // 3. 路由協議摘要
  let routingInfo='';
  if(model.ospf.length>0){
    routingInfo+='🔹 OSPF' + tkColon() + '\n';
    model.ospf.forEach((o,idx)=>{
      routingInfo+=`  • Process ${o.pid}: ${tr('lbl.ospfRid')} ${o.routerId||'-'}, ${tr('doc.areaCount')}: ${o.areas.length}\n`;
    });
  }
  if(model.bgp.length>0){
    routingInfo+='🔹 BGP' + tkColon() + '\n';
    model.bgp.forEach((b,idx)=>{
      routingInfo+=`  • AS ${b.asn}: ${tr('lbl.bgpRid')} ${b.routerId||'-'}, ${tr('doc.peerCount')}: ${b.peers.length}\n`;
    });
  }
  if(model.routes.length>0){
    routingInfo+=`🔹 ${tr('sec.routes')}${tkColon()}\n`;
    routingInfo+=`  • ${tr('doc.routeCount')}: ${model.routes.length}\n`;
  }
  if(routingInfo){
    docData.sections.push({
      title:tr('doc.routingTitle'),
      type:'text',
      content:routingInfo
    });
  }

  // 4. 冗餘配置
  let redundancyInfo='';
  if(model.lacp.length>0){
    redundancyInfo+=`🔹 ${tr('sec.lacp')}${tkColon()}\n`;
    model.lacp.forEach(lag=>{
      redundancyInfo+=`  • ${lag.id} (${lag.mode || 'static'}mode): ${tr('doc.portCount')}: ${lag.members.length}\n`;
    });
  }
  if(model.vrrp.length>0){
    redundancyInfo+=`🔹 ${tr('sec.vrrp')}${tkColon()}\n`;
    model.vrrp.forEach(v=>{
      // 純 IPv6 VRRP（vip 空、vip6 有值）時改顯示 VIP(v6)，避免摘要文件出現空白 VIP
      const vipLabel=v.vip?`VIP ${v.vip}`:`VIP(v6) ${v.vip6}`;
      redundancyInfo+=`  • VRID ${v.vrid}: ${vipLabel}, ${tr('th.vrrpPriority')} ${v.priority}\n`;
    });
  }
  if(redundancyInfo){
    docData.sections.push({
      title:tr('doc.redundancyTitle'),
      type:'text',
      content:redundancyInfo
    });
  }

  return docData;
}

function generateDocumentationAsText(){
  const docData=buildDocData();
  downloadDocumentationAsText(docData);
}


function downloadDocumentationAsText(docData){
  let doc=`═══════════════════════════════════════════\n`;
  doc+=`${docData.device.hostname} - ${tr('doc.title')}\n`;
  doc+=`═══════════════════════════════════════════\n\n`;

  doc+=`📋 ${tr('doc.deviceInfo')}\n`;
  doc+=`───────────────────────────────────────────\n`;
  doc+=`${tr('lbl.hostname')}${tkColon()}${docData.device.hostname}\n`;
  doc+=`${tr('lbl.vendor')}${tkColon()}${docData.device.vendor}\n`;
  doc+=`${tr('doc.timestamp')}${tkColon()}${docData.device.generatedTime}\n`;
  doc+=`${docData.device.disclaimer}\n\n`;

  docData.sections.forEach(section=>{
    doc+=`📌 ${section.title}\n`;
    doc+=`───────────────────────────────────────────\n`;

    if(section.type==='table'){
      doc+=section.columns.join(' | ')+'\n';
      doc+='─'.repeat(section.columns.reduce((a,c)=>a+c.length+3,0))+'\n';
      section.rows.forEach(row=>{
        doc+=row.join(' | ')+'\n';
      });
    }else if(section.type==='text'){
      doc+=section.content;
    }
    doc+='\n\n';
  });

  // 使用純 JavaScript 下載（不依賴外部庫）
  const timestamp=new Date().toISOString().replace(/[:\-]/g,'').slice(0,14);
  const filename=`${docData.device.hostname}_${tr('doc.title')}_${timestamp}.txt`;
  dlTxt(doc,filename);
}

function generateDocumentationAsDocx(){
  if(!window.docx){
    alert(tr('doc.wordError'));
    return;
  }

  const docData=buildDocData();

  // 建構 Word 文檔的子元素（children 陣列）
  const children=[];

  // 標題
  children.push(new docx.Paragraph({
    text:docData.title,
    style:'Heading1',
    alignment:docx.AlignmentType.CENTER
  }));

  children.push(new docx.Paragraph({text:''}));

  // 設備信息表格
  const deviceRows=[
    new docx.TableRow({
      children:[
        new docx.TableCell({children:[new docx.Paragraph(tr('lbl.hostname'))],shading:{fill:'D3D3D3'}}),
        new docx.TableCell({children:[new docx.Paragraph(docData.device.hostname)]})
      ]
    }),
    new docx.TableRow({
      children:[
        new docx.TableCell({children:[new docx.Paragraph(tr('lbl.vendor'))],shading:{fill:'D3D3D3'}}),
        new docx.TableCell({children:[new docx.Paragraph(docData.device.vendor)]})
      ]
    }),
    new docx.TableRow({
      children:[
        new docx.TableCell({children:[new docx.Paragraph(tr('doc.timestamp'))],shading:{fill:'D3D3D3'}}),
        new docx.TableCell({children:[new docx.Paragraph(docData.device.generatedTime)]})
      ]
    }),
    new docx.TableRow({
      children:[
        new docx.TableCell({children:[new docx.Paragraph(tr('doc.disclaimer'))],shading:{fill:'D3D3D3'}}),
        new docx.TableCell({children:[new docx.Paragraph(docData.device.disclaimer)]})
      ]
    })
  ];

  children.push(new docx.Table({
    rows:deviceRows,
    width:{size:100,type:docx.WidthType.PERCENTAGE}
  }));

  children.push(new docx.Paragraph({text:''}));

  // 各 section（VLAN、Interface 等）
  docData.sections.forEach(section=>{
    children.push(new docx.Paragraph({
      text:section.title,
      style:'Heading2'
    }));

    if(section.type==='table'){
      // 轉換 CSV 風格的行陣列為 docx TableRow
      const tableRows=[];

      // 標題列
      const headerCells=section.columns.map(col=>
        new docx.TableCell({
          children:[new docx.Paragraph(col)],
          shading:{fill:'E8E8E8'}
        })
      );
      tableRows.push(new docx.TableRow({children:headerCells}));

      // 資料列
      section.rows.forEach(row=>{
        const dataCells=row.map(cell=>
          new docx.TableCell({
            children:[new docx.Paragraph(String(cell||''))]
          })
        );
        tableRows.push(new docx.TableRow({children:dataCells}));
      });

      children.push(new docx.Table({
        rows:tableRows,
        width:{size:100,type:docx.WidthType.PERCENTAGE}
      }));
    }else if(section.type==='text'){
      // 純文字段落（保留換行）
      section.content.split('\n').forEach(line=>{
        children.push(new docx.Paragraph(line||' '));
      });
    }

    children.push(new docx.Paragraph({text:''}));
  });

  // 建構 Word 文檔
  const doc=new docx.Document({sections:[{children}]});

  // 使用 docx.Packer 生成 Uint8Array（瀏覽器版 docx 不支援 toBuffer，會拋出 nodebuffer is not supported，改用 toBlob 再轉換）
  docx.Packer.toBlob(doc).then(blob=>blob.arrayBuffer()).then(ab=>{
    const buffer=new Uint8Array(ab);
    const timestamp=new Date().toISOString().replace(/[:\-]/g,'').slice(0,14);
    const filename=`${docData.device.hostname}_${tr('doc.title')}_${timestamp}.docx`;
    downloadFile(buffer,filename,'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
  }).catch(err=>{
    console.error('Word 生成失敗:',err);
    alert(tr('doc.wordGenFailed'));
  });
}

function generateDocumentationAsJSON(){
  const docData=buildDocData();
  const jsonStr=JSON.stringify(docData,null,2);
  const timestamp=new Date().toISOString().replace(/[:\-]/g,'').slice(0,14);
  const filename=`${docData.device.hostname}_${tr('doc.title')}_${timestamp}.json`;
  const blob=new Blob([jsonStr],{type:'application/json;charset=utf-8'});
  const url=URL.createObjectURL(blob);
  const link=document.createElement('a');
  link.href=url;
  link.download=filename;
  link.click();
  URL.revokeObjectURL(url);
}

// 在產生結果卡片加入批量按鈕
window.addEventListener('load',function(){
  loadGenGoldRules();
  const outActions=document.querySelector('.out-actions');
  if(outActions&&!outActions.querySelector('[onclick*="toggleBulkCard"]')){
    const bulkBtn=document.createElement('button');
    bulkBtn.className='act-btn';
    bulkBtn.style.marginLeft='auto';
    bulkBtn.innerHTML=tr('btn.bulkToggle');
    bulkBtn.setAttribute('data-i18n','btn.bulkToggle');
    bulkBtn.onclick=toggleBulkCard;
    outActions.appendChild(bulkBtn);
  }
});

// 自動化工具輸出（第三十三輪 XN13）：buildAnsiblePlaybook()／buildNetmikoScript() 在 switch-generator-validate.js；
// 不支援的廠牌隱藏按鈕（Ansible 只有官方維護 *_config 模組的廠牌、Netmiko 依 device_type）
function refreshAutomationButtons(){
  const v=currentVendor();
  const a=document.getElementById('ansible-btn'),n=document.getElementById('netmiko-btn');
  if(a)a.style.display=GEN_ANSIBLE[v]?'':'none';
  if(n)n.style.display=GEN_NETMIKO[v]?'':'none';
}
function _autoNotes(){return [tr('auto.note_source'),tr('auto.note_check')];}
function downloadAnsible(){
  const t=document.getElementById('output').value;
  if(!t)return;
  const host=sanitizeZipEntryName(document.getElementById('hostname').value.trim()||'switch');
  const cfgFile=host+'.cfg';
  const r=buildAnsiblePlaybook(currentVendor(),host,cfgFile,_autoNotes());
  if(!r)return;
  const files={[cfgFile]:t,['push_'+host+'.yml']:r.playbook,'inventory.example.ini':r.inventory};
  const manifest='file,description\n'+[[cfgFile,tr('auto.f_cfg')],['push_'+host+'.yml',tr('auto.f_playbook')],['inventory.example.ini',tr('auto.f_inventory')]]
    .map(([f,d])=>csvCell(f)+','+csvCell(d)).join('\n')+'\n';
  downloadFile(createZip(files,manifest),host+'_ansible.zip','application/zip');
}
function downloadNetmiko(){
  const t=document.getElementById('output').value;
  if(!t)return;
  const host=sanitizeZipEntryName(document.getElementById('hostname').value.trim()||'switch');
  const py=buildNetmikoScript(currentVendor(),host,t,_autoNotes());
  if(!py)return;
  const b=new Blob([py],{type:'text/x-python;charset=utf-8'}),url=URL.createObjectURL(b),a=document.createElement('a');
  a.href=url;a.download='push_'+host+'.py';a.click();URL.revokeObjectURL(url);
}
function downloadOutput(){
  const t=document.getElementById('output').value;
  if(!t)return;
  clearDraftAfterExport();
  const hostname=document.getElementById('hostname').value.trim()||'switch';
  if(currentVendor()==='sonic'){
    // config_db.json 本體就是 JSON，比照 generateDocumentationAsJSON() 既有 Blob 寫法，
    // 不可沿用下面固定 .cfg + text/plain 的 dlTxt()
    const blob=new Blob([t],{type:'application/json;charset=utf-8'});
    const url=URL.createObjectURL(blob);
    const link=document.createElement('a');
    link.href=url;
    link.download=hostname+'_config_db.json';
    link.click();
    URL.revokeObjectURL(url);
    return;
  }
  dlTxt(t,hostname+'.cfg');
}


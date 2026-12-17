// switch-generator-convert-ui.js — 跨廠牌轉換：目標型號埠對應、轉換摘要、埠對應表 CSV、轉換報告與讀回驗證（RV18-3 由 app.js 依原順序切出）
// ── 跨廠牌轉換（XN39）：目標型號埠對應＋轉換摘要（XN40 交換器部分）──────────────────────
// 純函式在 switch-generator-portmap.js（SwPortMap）；本段只處理畫面。對應與轉換前的 model 只存記憶體 _swc
const _swc={target:'',model:'',map:null,undo:null,summary:null,rtSeq:0,last:null,csvMsg:''};
const _swcVendor=v=>v==='h3c'?'comware':v;
function swcWarnText(w){
  return tr('swpm.w_'+w.code).replace('{port}',esc(w.port||'')).replace('{dst}',esc(w.dst||'')).replace('{other}',esc(w.other||''))
    .replace('{from}',esc(w.from||'')).replace('{to}',esc(w.to||'')).replace('{n}',esc(w.n==null?'':w.n)).replace('{pvid}',esc(w.pvid||''));
}
// 轉換前後安全稽核比對（XN45）：減少／消失常是轉換時該設定沒帶過去，不說成改善
const SWAC_COLOR={new:'var(--red)',worse:'var(--red)',noeval:'var(--text-dim)',less:'var(--orange)',gone:'var(--orange)'};
function swcAuditHtml(s,plain){
  const c=plain?{new:'#b91c1c',worse:'#b91c1c',noeval:'#6b7280',less:'#b45309',gone:'#b45309'}:SWAC_COLOR;
  let h=`<div style="margin-top:12px"><div style="font-weight:600;font-size:13px;margin-bottom:4px">🛡 ${esc(tr('swac.title'))}</div>`;
  if(s.auditRunning)return h+`<div style="font-size:12px;opacity:.7">${esc(tr('swac.running'))}</div></div>`;
  if(!s.audit)return h+`<div style="font-size:12px;opacity:.7">${esc(tr('swac.unavailable'))}${s.auditError?' '+esc(s.auditError):''}</div></div>`;
  const a=s.audit, hs=x=>x?`${esc(String(x.score))}${tkParen(esc(String(x.grade)))}`:'-';
  h+=`<div style="font-size:11px;opacity:.75;margin-bottom:6px">${esc(tr('swac.note'))}</div><div style="font-size:13px;margin-bottom:6px">${esc(tr('swac.health'))}${tkColon()}${hs(a.health.before)} → ${hs(a.health.after)}</div>`;
  // 目標不評估的項目不計入轉換後健康度，分數變高可能只是少檢查幾項
  const ne=a.rows.filter(r=>r.status==='noeval').length;
  if(ne)h+=`<div style="font-size:11px;color:${plain?'#b45309':'var(--orange)'};margin-bottom:6px">⚠ ${esc(tr('swac.health_noeval').replace('{n}',ne))}</div>`;
  if(!a.rows.length)return h+`<div style="font-size:12px;color:${plain?'#15803d':'var(--green)'}">✓ ${esc(tr('swac.none'))}${a.same?' '+esc(tr('swac.same').replace('{n}',a.same)):''}</div></div>`;
  h+=`<table class="tbl"><thead><tr><th>${esc(tr('swac.col_item'))}</th><th>${esc(tr('swac.col_risk'))}</th><th>${esc(tr('swac.col_before'))}</th><th>${esc(tr('swac.col_after'))}</th><th>${esc(tr('swac.col_status'))}</th></tr></thead><tbody>`
    +a.rows.map(r=>`<tr><td>${esc(r.label)} <span style="font-size:11px;opacity:.7">${esc(r.id)}</span></td><td>${esc(r.risk||'-')}</td><td>${r.before==null?'-':r.before}</td><td>${r.after==null?'-':r.after}</td><td style="color:${c[r.status]};font-weight:600">${esc(tr('swac.st_'+r.status))}</td></tr>`).join('')+'</tbody></table>';
  if(a.same)h+=`<div style="font-size:11px;opacity:.7;margin-top:4px">${esc(tr('swac.same').replace('{n}',a.same))}</div>`;
  return h+'</div>';
}
function swcSummaryHtml(s){
  if(!s)return'';
  let h=`<div style="margin-top:12px"><div style="font-weight:600;font-size:13px;margin-bottom:4px">🧪 ${esc(tr('swpm.sum_title'))}</div>`;
  if(_swc.last&&_swc.last.summary===s)h+=`<div style="margin-bottom:6px"><button type="button" class="act-btn" data-swpm="report">📄 ${esc(tr('swpm.report'))}</button>`
    +(_swc.last.rows?`<button type="button" class="act-btn" data-swpm="cabling">⬇ ${esc(tr('swpm.cabling'))}</button>`:'')+'</div>';
  h+=`<table class="tbl" style="max-width:560px"><thead><tr><th>${esc(tr('swpm.sum_item'))}</th><th>${esc(tr('swpm.sum_before'))}</th><th>${esc(tr('swpm.sum_after'))}</th><th></th></tr></thead><tbody>`
    +s.rows.map(r=>`<tr><td>${esc(tr('swpm.k_'+r.key))}</td><td>${r.before}</td><td style="${r.before!==r.after?'color:var(--orange);font-weight:600':''}">${r.after}</td><td style="color:var(--red)">${r.dropped?esc(tr('swpm.sum_dropped')):''}</td></tr>`).join('')
    +'</tbody></table>';
  if(s.vendorOnly.length)h+=`<div style="font-size:12px;color:var(--orange);margin-top:6px">⚠ ${esc(tr('swpm.sum_vendor_only'))} ${s.vendorOnly.map(x=>esc(x.key)+' ('+esc(x.vendor)+')').join(', ')}</div>`;
  (s.notes||[]).forEach(n=>{h+=`<div style="font-size:12px;color:var(--orange)">⚠ ${swcWarnText(n)}</div>`;});
  if(s.rt){
    const ok=!s.rt.missingVlans.length&&!s.rt.ifaceDiffs.length;
    h+=`<div style="font-size:12px;margin-top:6px;color:${ok?'var(--green)':'var(--orange)'}">${esc(tr(ok?'swpm.rt_ok':'swpm.rt_diff').replace('{n}',s.rt.checked))}</div>`;
    if(!ok)h+=`<div class="mono" style="font-size:11px">${s.rt.missingVlans.map(v=>'VLAN '+esc(v)).concat(s.rt.ifaceDiffs.map(d=>esc(d.port)+' '+esc(d.why)+(d.want?' '+esc(d.want)+'→'+esc(d.got):''))).slice(0,30).join('<br>')}</div>`;
  }else if(s.rtError)h+=`<div style="font-size:12px;color:var(--orange);margin-top:6px">${esc(tr('swpm.rt_fail'))} ${esc(s.rtError)}</div>`;
  else if(s.rtRunning)h+=`<div style="font-size:12px;color:var(--text-dim);margin-top:6px">${esc(tr('swpm.rt_running'))}</div>`;
  h+=swcAuditHtml(s);
  return h+'</div>';
}
// PoE 需求警示（XN162）：來源型號取表單目前選的型號（轉換前），目標為轉換卡片選的型號；型號資料沒有 poe 旗標時為 null（不判斷）
function _swcPoe(targetModelValue){
  const pf=m=>m&&typeof m.poe==='boolean'?m.poe:null;
  const srcVal=(document.getElementById('device-model')||{}).value||'';
  const src=srcVal?findDeviceModel(currentVendor(),srcVal):null;
  const tv=_swcVendor(_swc.target), dst=tv&&targetModelValue?findDeviceModel(tv,targetModelValue):null;
  const dp=dst?poePortNames(dst):null;
  return {src:pf(src),dst:pf(dst),dstPorts:dp?new Set(dp):null};
}
function swcRender(){
  const body=document.getElementById('swconv-body');
  if(!body)return;
  const sel='padding:4px 8px;border-radius:6px;border:1px solid var(--border);background:var(--surface2);color:var(--text);font-size:12px';
  const model=collectModel();
  const srcVendor=document.getElementById('vendor').value;
  const vendors=[...document.querySelectorAll('#vendor option')].filter(o=>o.value!==srcVendor);
  if(!_swc.target||_swc.target===srcVendor)_swc.target='';
  let h=`<div style="font-size:11px;color:var(--text-dim);margin-bottom:8px">${esc(tr('swpm.note'))}</div>`;
  if(_swc.undo)h+=`<div style="margin-bottom:8px"><button type="button" class="act-btn" data-swpm="undo">${esc(tr('swpm.undo'))}</button></div>`;
  if(!(model.interfaces||[]).length){ body.innerHTML=h+`<div style="font-size:12px;color:var(--text-dim)">${esc(tr('swpm.empty'))}</div>`+swcSummaryHtml(_swc.summary); return; }
  h+=`<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:8px">
    <label style="font-size:12px">${esc(tr('swpm.target_vendor'))}</label>
    <select data-swpm="vendor" style="${sel}"><option value="">—</option>${vendors.map(o=>`<option value="${esc(o.value)}"${o.value===_swc.target?' selected':''}>${esc(o.textContent)}</option>`).join('')}</select>`;
  const tv=_swcVendor(_swc.target);
  if(tv){
    const cur=DEVICE_MODELS[tv]||[], nb=netboxModelsFor(tv);
    h+=`<label style="font-size:12px">${esc(tr('swpm.target_model'))}</label><select data-swpm="model" style="${sel};max-width:340px"><option value="">${esc(tr('swpm.model_none'))}</option>`
      +cur.map(m=>`<option value="${esc(m.value)}"${m.value===_swc.model?' selected':''}>${esc(tkModelLabel(m.label))}</option>`).join('')
      +(nb.length?`<optgroup label="${esc(tr('swpm.netbox_group').replace('{n}',nb.length))}">${nb.map(m=>`<option value="${esc(m.value)}"${m.value===_swc.model?' selected':''}>${esc(m.label)}</option>`).join('')}</optgroup>`:'')+'</select>';
  }
  const dm=tv&&_swc.model?findDeviceModel(tv,_swc.model):null;
  let sug=null;
  if(dm){
    sug=SwPortMap.suggestSwitchMap(model,expandDeviceModelPorts(dm));
    if(!_swc.map)_swc.map=Object.assign(Object.create(null),sug.map);
    sug.warnings=SwPortMap.switchMapWarnings(model,sug.targets,_swc.map,sug.info,_swcPoe(_swc.model));
    h+=`<button type="button" class="act-btn" data-swpm="reset">${esc(tr('swpm.reset'))}</button><button type="button" class="gen-btn" data-swpm="apply" style="padding:6px 14px">${esc(tr('swpm.apply'))}</button>`
      +`<button type="button" class="act-btn" data-swpm="csvexport">⬇ ${esc(tr('swpm.csv_export'))}</button><button type="button" class="act-btn" data-swpm="csvimport">⬆ ${esc(tr('swpm.csv_import'))}</button>`
      +`<input type="file" accept=".csv,text/csv" data-swpm="csvfile" style="display:none">`;
  }else if(tv)h+=`<button type="button" class="gen-btn" data-swpm="apply" style="padding:6px 14px">${esc(tr('swpm.apply_nomodel'))}</button>`;
  h+='</div>';
  if(_swc.csvMsg)h+=`<div style="font-size:12px;margin-bottom:8px">${esc(_swc.csvMsg)}</div>`;
  if(sug){
    const byPort={};
    sug.warnings.forEach(w=>{ if(w.port)(byPort[w.port]=byPort[w.port]||[]).push(w); });
    const nb=_swcNeighbors(model), nbCol=!!(nb&&Object.keys(nb).length);
    if(!nbCol)h+=`<div style="font-size:11px;color:var(--text-dim);margin-bottom:6px">${esc(tr('swpm.lldp_hint'))}</div>`;
    h+=`<div style="overflow-x:auto"><table class="tbl"><thead><tr><th>${esc(tr('swpm.col_src'))}</th><th>${esc(tr('swpm.col_speed'))}</th><th>${esc(tr('swpm.col_use'))}</th>${nbCol?`<th>${esc(tr('swpm.col_neighbor'))}</th>`:''}<th>${esc(tr('swpm.col_dst'))}</th><th>${esc(tr('swpm.col_warn'))}</th></tr></thead><tbody>`;
    sug.ports.forEach(p=>{
      const cur=_swc.map[p.name]||'';
      const opts=`<option value="">${esc(tr('swpm.unmapped_opt'))}</option>`+sug.targets.map(t=>`<option value="${esc(t.name)}"${t.name===cur?' selected':''}>${esc(t.name)} (${esc(t.speed)}${t.mgmt?' mgmt':''})</option>`).join('');
      h+=`<tr><td class="mono">${esc(p.name)}</td><td>${esc(p.speed)}</td><td style="font-size:11px">${esc(p.use||'-')}</td>${nbCol?`<td style="font-size:11px" data-swpm-nb>${esc(SwPortMap.neighborText(nb[p.name]))||'-'}</td>`:''}<td><select data-swpm="port" data-src="${esc(p.name)}" style="${sel}">${opts}</select></td><td style="font-size:11px">${(byPort[p.name]||[]).map(w=>`<div style="color:var(--orange)">⚠ ${swcWarnText(w)}</div>`).join('')||'-'}</td></tr>`;
    });
    h+='</tbody></table></div>';
    sug.warnings.filter(w=>!w.port).forEach(w=>{h+=`<div style="font-size:12px;color:var(--orange)">⚠ ${swcWarnText(w)}</div>`;});
  }
  body.innerHTML=h+swcSummaryHtml(_swc.summary);
}
function swcApply(){
  const target=_swc.target; if(!target)return;
  const tv=_swcVendor(target);
  const before=collectModel();
  const poeInfo=_swcPoe(_swc.model);  // 套用後表單換成目標廠牌與型號，來源型號要先取

  const nbBefore=_swcNeighbors(before);
  const renamed=_swc.map?SwPortMap.renameSwitchModel(before,_swc.map):before;
  const ad=SwPortMap.adaptModelForVendor(renamed,target);
  _swc.undo=before;
  applyModelToForm(ad.model);
  updateDeviceModelOptions();
  const dmSel=document.getElementById('device-model');
  if(dmSel&&_swc.model){dmSel.value=_swc.model;updateAppliedModelNotice();}
  const summary=SwPortMap.conversionSummary(before,ad.model,VENDOR_UNSUPPORTED[tv],VENDOR_INCAPABLE[tv]);
  summary.notes=ad.notes;
  // 讀回驗證（XN43）：產生目標文字後以隱藏 iframe 開交換器分析頁讀回比對（swcReadback），結果非同步更新摘要
  const seq=++_swc.rtSeq;
  let txt='';
  if(!validateForm().valid)summary.rtError=tr('swpm.rt_invalid');
  else{
    try{ generate(false,true); txt=(document.getElementById('output').value||'').replace(/\r\n/g,'\n'); }catch(e){summary.rtError=e.message;}
  }
  // 讀回（未上傳解析器時的一致性比對）與轉換前後安全稽核比對（XN45）共用同一個 iframe：
  // 來源廠牌文字以套用前的 model 產生（與轉換後同一條產生路徑，比對的是轉換造成的差異）
  if(txt){
    const needRt=!summary.rt&&!summary.rtError;
    if(needRt)summary.rtRunning=true;
    summary.auditRunning=true;
    const after=collectModel();
    let srcTxt='';
    try{ srcTxt=assembleConfigFor(withSviInterfaces(before)).replace(/\r\n/g,'\n'); }catch(e){ /* 來源無法產生時只做讀回 */ }
    swcReadbackMany(srcTxt?[txt,srcTxt]:[txt]).then(rs=>{
      if(seq!==_swc.rtSeq||_swc.summary!==summary)return;  // 之後又轉換或復原，結果作廢
      const [ra,rb]=rs;
      if(needRt){ summary.rtRunning=false; if(ra.error)summary.rtError=ra.error; else summary.rt=SwPortMap.roundTripCheck(after,ra); }
      summary.auditRunning=false;
      if(ra&&!ra.error&&rb&&!rb.error)summary.audit=SwPortMap.compareAudit(_swAuditOf(rb),_swAuditOf(ra));
      else summary.auditError=(rb&&rb.error)||(ra&&ra.error)||'';
      swcRender();
    });
  }
  // 轉換報告與現場接線用埠對應表（XN44）：保存這次的對應、來源埠資料與目標埠
  const dm=_swc.model?findDeviceModel(tv,_swc.model):null;
  const sg=dm?SwPortMap.suggestSwitchMap(before,expandDeviceModelPorts(dm)):null;
  const map=Object.assign(Object.create(null),_swc.map||{});
  _swc.last={ srcVendor:_swcVendorLabel(before.brand==='h3c'?'h3c':before.vendor), dstVendor:_swcVendorLabel(target), modelId:_swc.model, modelLabel:dm?dm.label:'',
    rows:sg?_swcRows(before,map,sg.targets,SwPortMap.switchMapWarnings(before,sg.targets,map,sg.info,poeInfo)):null, summary, time:new Date().toLocaleString(tkLocale()), target };
  // 鄰居跟著埠改名，復原時還原
  if(nbBefore&&_swc.map)window._swcNb={map:SwPortMap.renameNeighbors(nbBefore,_swc.map),prev:window._swcNb};
  _swc.summary=summary; _swc.map=null; _swc.target=''; _swc.model=''; _swc.csvMsg='';
  swcRender();
}
// ── 埠對應表 CSV 與轉換報告（XN44）──────────────────────────────────────────────
const _swcVendorLabel=v=>{const o=document.querySelector('#vendor option[value="'+v+'"]');return o?o.textContent:v;};
const swcWarnPlain=w=>tr('swpm.w_'+w.code).replace('{port}',w.port||'').replace('{dst}',w.dst||'').replace('{other}',w.other||'')
  .replace('{from}',w.from||'').replace('{to}',w.to||'').replace('{n}',w.n==null?'':w.n).replace('{pvid}',w.pvid||'');
// 逐埠資料列：{rows:[{source,target,usage,description,sourceSpeed,targetSpeed,notes}], extraNotes}
// 鄰居對應表（XN46）：{埠: [鄰居]}，沒有鄰居資料時回傳 null
function _swcNeighbors(model){
  const s=window._swcNb;
  if(!s)return null;
  if(!s.map)s.map=SwPortMap.neighborMap(s.lldp,(model.interfaces||[]).map(i=>i.name));
  return s.map;
}
function _swcRows(model,map,targets,warnings){
  const nb=_swcNeighbors(model);
  const desc=Object.create(null);
  (model.interfaces||[]).forEach(i=>{desc[i.name]=i.desc||'';});
  const tBy=Object.create(null); targets.forEach(t=>{tBy[t.name]=t;});
  const ports=SwPortMap.sourcePortsOf(model), names=new Set(ports.map(p=>p.name));
  return { rows:ports.map(p=>{const d=map[p.name]||'';return {source:p.name,target:d,usage:p.use||'',description:desc[p.name]||'',neighbor:SwPortMap.neighborText(nb&&nb[p.name]),sourceSpeed:p.speed,targetSpeed:tBy[d]?tBy[d].speed+(tBy[d].mgmt?' mgmt':''):'',
      notes:warnings.filter(w=>w.port===p.name).map(swcWarnPlain)};}),
    extraNotes:warnings.filter(w=>!w.port||!names.has(w.port)).map(swcWarnPlain) };
}
function swcMapCsv(r,meta){
  return '\uFEFF'+SwPortMap.buildMapCsv(meta,['source_port','target_port','usage','description','neighbor','source_speed','target_speed','notes'],
    r.rows.map(x=>({source_port:x.source,target_port:x.target,usage:x.usage,description:x.description,neighbor:x.neighbor,source_speed:x.sourceSpeed,target_speed:x.targetSpeed,notes:x.notes.join(' / ')})));
}
// 套用前：目前畫面上的對應
function swcExportCurrentCsv(){
  const tv=_swcVendor(_swc.target), dm=tv&&_swc.model?findDeviceModel(tv,_swc.model):null;
  if(!dm||!_swc.map)return;
  const model=collectModel(), sg=SwPortMap.suggestSwitchMap(model,expandDeviceModelPorts(dm));
  const r=_swcRows(model,_swc.map,sg.targets,SwPortMap.switchMapWarnings(model,sg.targets,_swc.map,sg.info,_swcPoe(_swc.model)));
  downloadFile(swcMapCsv(r,{target_vendor:_swc.target,target_model:_swc.model,source_vendor:document.getElementById('vendor').value}),`sw_portmap_${_swc.target}_${_swc.model.replace(/^nb:/,'')}.csv`,'text/csv');
}
function swcImportCsv(text){
  const tv=_swcVendor(_swc.target), dm=tv&&_swc.model?findDeviceModel(tv,_swc.model):null;
  if(!dm)return;
  const model=collectModel(), sg=SwPortMap.suggestSwitchMap(model,expandDeviceModelPorts(dm));
  const pr=SwPortMap.parseMapCsv(text);
  if(pr.errors.length){_swc.csvMsg=tr(pr.errors[0].code==='empty'?'swpm.csv_err_empty':'swpm.csv_err_header');swcRender();return;}
  const res=SwPortMap.applyMapRows(pr.rows,sg.ports.map(p=>p.name),sg.targets.map(t=>t.name));
  // 匯入的列覆蓋目前對應，檔案沒列到的埠維持原樣
  _swc.map=Object.assign(Object.create(null),_swc.map||sg.map,res.map);
  const parts=[tr('swpm.csv_done').replace('{n}',res.applied)];
  if(pr.meta.target_model&&pr.meta.target_model!==_swc.model)parts.push(tr('swpm.csv_model_diff').replace('{model}',pr.meta.target_model));
  if(res.skipped.length)parts.push(tr('swpm.csv_skipped').replace('{n}',res.skipped.length)+' '+res.skipped.slice(0,8).map(x=>`#${x.line} ${x.port}${tkParen(tr('swpm.csv_skip_'+x.code))}`).join(tkSep()));
  _swc.csvMsg=parts.join(' ');
  swcRender();
}
// 套用後：這次轉換用的對應（現場接線用）
function swcExportLastCsv(){
  const L=_swc.last; if(!L||!L.rows)return;
  downloadFile(swcMapCsv(L.rows,{target_vendor:L.target,target_model:L.modelId}),`sw_portmap_${L.target}_${String(L.modelId).replace(/^nb:/,'')}.csv`,'text/csv');
}
// 轉換報告：單一 HTML，不含 script，CSP 只允許內嵌樣式；所有值經 esc()
function swcReportHtml(L){
  const e=v=>esc(v==null?'':String(v)), s=L.summary||{rows:[],vendorOnly:[],notes:[]};
  const list=a=>a&&a.length?`<ul>${a.map(x=>`<li>${e(x)}</li>`).join('')}</ul>`:`<p class="dim">${e(tr('swrpt.none'))}</p>`;
  let h=`<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>${e(tr('swrpt.title'))}</title><style>
body{font-family:system-ui,-apple-system,Segoe UI,Noto Sans TC,Microsoft JhengHei,PingFang TC,sans-serif;color:#1f2937;margin:24px;font-size:13px;line-height:1.5}h1{font-size:20px}
h2{font-size:15px;margin-top:22px;border-bottom:1px solid #d1d5db;padding-bottom:4px}table{border-collapse:collapse;margin:6px 0}
th,td{border:1px solid #d1d5db;padding:4px 8px;text-align:left;vertical-align:top}th{background:#f9fafb}.mono{font-family:ui-monospace,Consolas,Menlo,monospace;font-size:12px}
.dim{color:#6b7280}.warn{color:#b45309}.ok{color:#15803d}
</style></head><body><h1>${e(tr('swrpt.title'))}</h1><p class="dim">${e(tr('swrpt.disclaimer'))}</p>
<table><tr><th>${e(tr('swrpt.src'))}</th><td>${e(L.srcVendor)}</td></tr><tr><th>${e(tr('swrpt.dst'))}</th><td>${e(L.dstVendor)}${L.modelLabel?' / '+e(L.modelLabel):''}</td></tr><tr><th>${e(tr('swrpt.time'))}</th><td>${e(L.time)}</td></tr></table>`;
  const nbCol=!!(L.rows&&L.rows.rows.some(r=>r.neighbor));
  h+=`<h2>${e(tr('swpm.title'))}</h2>`+(L.rows
    ?`<table><tr><th>${e(tr('swpm.col_src'))}</th><th>${e(tr('swpm.col_speed'))}</th><th>${e(tr('swpm.col_use'))}</th><th>${e(tr('swrpt.col_desc'))}</th>${nbCol?`<th>${e(tr('swpm.col_neighbor'))}</th>`:''}<th>${e(tr('swpm.col_dst'))}</th><th>${e(tr('swpm.col_warn'))}</th></tr>`
      +L.rows.rows.map(r=>`<tr><td class="mono">${e(r.source)}</td><td>${e(r.sourceSpeed)}</td><td>${e(r.usage||'-')}</td><td>${e(r.description||'-')}</td>${nbCol?`<td>${e(r.neighbor||'-')}</td>`:''}<td class="mono">${e(r.target||tr('swpm.unmapped_opt'))}${r.targetSpeed?' <span class="dim">('+e(r.targetSpeed)+')</span>':''}</td><td class="warn">${r.notes.map(e).join('<br>')||'-'}</td></tr>`).join('')
      +'</table>'+(L.rows.extraNotes.length?list(L.rows.extraNotes):'')
    :`<p class="dim">${e(tr('swrpt.no_map'))}</p>`);
  h+=`<h2>${e(tr('swpm.sum_title'))}</h2><table><tr><th>${e(tr('swpm.sum_item'))}</th><th>${e(tr('swpm.sum_before'))}</th><th>${e(tr('swpm.sum_after'))}</th><th></th></tr>`
    +s.rows.map(r=>`<tr><td>${e(tr('swpm.k_'+r.key))}</td><td>${r.before}</td><td>${r.after}</td><td class="warn">${r.dropped?e(tr('swpm.sum_dropped')):''}</td></tr>`).join('')+'</table>';
  const adj=(s.notes||[]).map(swcWarnPlain).concat(s.vendorOnly.length?[tr('swpm.sum_vendor_only')+' '+s.vendorOnly.map(x=>x.key+' ('+x.vendor+')').join(', ')]:[]);
  h+=`<h2>${e(tr('swrpt.adjust_title'))}</h2>`+list(adj);
  h+=`<h2>${e(tr('swrpt.rt_title'))}</h2>`;
  if(s.rt){const ok=!s.rt.missingVlans.length&&!s.rt.ifaceDiffs.length;
    h+=`<p class="${ok?'ok':'warn'}">${e(tr(ok?'swpm.rt_ok':'swpm.rt_diff').replace('{n}',s.rt.checked))}</p>`+(ok?'':list(s.rt.missingVlans.map(v=>'VLAN '+v).concat(s.rt.ifaceDiffs.map(d=>d.port+' '+d.why+(d.want?' '+d.want+'→'+d.got:'')))));}
  else h+=`<p class="dim">${e(s.rtError?tr('swpm.rt_fail')+' '+s.rtError:tr(s.rtRunning?'swpm.rt_running':'swrpt.none'))}</p>`;
  h+=swcAuditHtml(s,true);
  return h+'</body></html>';
}
function swcDownloadReport(){
  const L=_swc.last; if(!L)return;
  downloadFile(swcReportHtml(L),`sw_conversion_report_${L.target}_${new Date().toISOString().slice(0,10)}.html`,'text/html');
}
// 讀回產生結果：成功為 {vendor,vlans,interfaces,health,audit}
function swcReadbackMany(texts){ return swAnalyzerFrame('_naSwReadback','_naSwReadbackResult',texts.map(text=>({text}))); }
function swcReadback(text){ return swcReadbackMany([text]).then(r=>r[0]); }
// 讀回結果轉成 compareAudit() 的輸入：evaluated 為評估過的項目，audit 只含數值大於 0 者
const _swAuditOf=r=>({ health:r.health||null, findings:(r.evaluated||Object.keys(r.audit||{})).map(id=>{const f=(r.audit||{})[id];return {id,label:f?f.label:id,risk:f?f.risk:'',value:f?f.v:0};}) });
document.addEventListener('change',e=>{
  const t=e.target;
  if(!t||!t.closest||!t.closest('#swconv-card'))return;
  const k=t.getAttribute('data-swpm');
  if(k==='vendor'){_swc.target=t.value;_swc.model='';_swc.map=null;_swc.csvMsg='';swcRender();}
  else if(k==='model'){_swc.model=t.value;_swc.map=null;_swc.csvMsg='';swcRender();}
  else if(k==='port'&&_swc.map){const s=t.getAttribute('data-src');if(s&&s!=='__proto__')_swc.map[s]=t.value;swcRender();}
  else if(k==='csvfile'&&t.files&&t.files[0]){const f=t.files[0];t.value='';f.text().then(swcImportCsv);}
});
document.addEventListener('click',e=>{
  const b=e.target&&e.target.closest?e.target.closest('#swconv-card button[data-swpm]'):null;
  if(!b)return;
  const k=b.getAttribute('data-swpm');
  if(k==='reset'){_swc.map=null;swcRender();}
  else if(k==='apply')swcApply();
  else if(k==='undo'&&_swc.undo){if(window._swcNb&&window._swcNb.prev)window._swcNb=window._swcNb.prev;applyModelToForm(_swc.undo);updateDeviceModelOptions();_swc.undo=null;_swc.summary=null;_swc.last=null;swcRender();}
  else if(k==='csvexport')swcExportCurrentCsv();
  else if(k==='csvimport'){const f=document.querySelector('#swconv-card input[data-swpm="csvfile"]');if(f)f.click();}
  else if(k==='report')swcDownloadReport();
  else if(k==='cabling')swcExportLastCsv();
});
// 卡片展開時才計算（表單內容可能在其他卡片被修改）
document.addEventListener('toggle',e=>{ if(e.target&&e.target.id==='swconv-details'&&e.target.open)swcRender(); },true);
window.swcRender=swcRender;
window.swcReportHtml=swcReportHtml;

// ── 一鍵改介面名稱（XN216）─────────────────────────────────────────────────────
// 介面名稱不像目前廠牌命名時，在介面表上方顯示提示列與按鈕；對應沿用跨廠牌轉換的 suggestSwitchMap／renameSwitchModel
// （LACP 成員、VRRP 追蹤等欄位一起改），只改不符的介面，已存在的名稱不當目標。_ifr 只存記憶體，供對照與復原
let _ifr=null;
function ifrRender(){
  const box=document.getElementById('ifname-fix'); if(!box)return;
  const vendor=currentVendor(), names=modelPortNames(collectModel()), mm=ifNameVendorMismatch(vendor,names);
  let h='';
  if(_ifr){
    h+=`<div>✅ ${esc(tr('ifr.done').replace('{n}',_ifr.rows.length).replace('{model}',tkModelLabel(_ifr.label)))} <button type="button" class="act-btn" data-ifr="undo">${esc(tr('ifr.undo'))}</button></div>`
      +`<details style="margin-top:4px"><summary>${esc(tr('ifr.map'))}</summary><table class="tbl" style="margin-top:4px;width:auto"><tbody>`
      +_ifr.rows.map(r=>`<tr><td class="mono">${esc(r[0])}</td><td>→</td><td class="mono">${esc(r[1])}</td></tr>`).join('')
      +_ifr.kept.map(n=>`<tr><td class="mono">${esc(n)}</td><td>—</td><td>${esc(tr('ifr.kept'))}</td></tr>`).join('')
      +'</tbody></table></details>';
  }
  if(mm&&mm.bad.length){
    h+=`<div${_ifr?' style="margin-top:6px"':''}>⚠️ ${esc(ifNameVendorWarning(vendor,names))} <button type="button" class="act-btn" data-ifr="go">${esc(tr('ifr.btn').replace('{vendor}',_vendorLabel(vendor)))}</button></div>`;
  }
  box.innerHTML=h; box.style.display=h?'':'none';
}
function ifrApply(){
  const before=collectModel(), vendor=currentVendor(), names=modelPortNames(before), mm=ifNameVendorMismatch(vendor,names);
  if(!mm||!mm.bad.length)return;
  const dmSel=document.getElementById('device-model'), dmValue=dmSel?dmSel.value:'';
  const dm=pickRenameModel(vendor,mm.bad.length,dmValue); if(!dm)return;
  const bad=new Set(mm.bad), exist=new Set(names.map(n=>String(n||'').trim()));
  // 只把不符的埠交給建議對應（LACP 成員一併帶入，維持速率與成員順序判斷）
  const isBad=n=>bad.has(String(n||'').trim());
  const sub=Object.assign({},before,{interfaces:(before.interfaces||[]).filter(i=>isBad(i.name)),lacp:(before.lacp||[]).map(g=>Object.assign({},g,{members:(g.members||[]).filter(isBad)}))});
  const sg=SwPortMap.suggestSwitchMap(sub,expandDeviceModelPorts(dm).filter(p=>!exist.has(p.name)));
  const map=Object.create(null);
  Object.keys(sg.map).forEach(k=>{ if(bad.has(k))map[k]=sg.map[k]; });
  const nbBefore=_swcNeighbors(before);
  _ifr={undo:before,dmValue,label:dm.label,rows:mm.bad.filter(n=>map[n]).map(n=>[n,map[n]]),kept:mm.bad.filter(n=>!map[n]),nbPrev:window._swcNb};
  applyModelToForm(SwPortMap.renameSwitchModel(before,map));
  updateDeviceModelOptions();
  if(dmSel&&dmValue){dmSel.value=dmValue;updateAppliedModelNotice();}
  if(nbBefore)window._swcNb={map:SwPortMap.renameNeighbors(nbBefore,map),prev:window._swcNb};
  ifrRender();
}
function ifrUndo(){
  if(!_ifr)return;
  const u=_ifr; _ifr=null;
  window._swcNb=u.nbPrev;
  applyModelToForm(u.undo);
  updateDeviceModelOptions();
  const dmSel=document.getElementById('device-model');
  if(dmSel&&u.dmValue){dmSel.value=u.dmValue;updateAppliedModelNotice();}
  ifrRender();
}
(function(){
  const body=document.getElementById('iface-body'), box=document.getElementById('ifname-fix');
  if(!body||!box)return;
  let t=null;
  const later=()=>{clearTimeout(t);t=setTimeout(ifrRender,150);};
  new MutationObserver(later).observe(body,{childList:true});
  const lb=document.getElementById('lacp-body');
  if(lb){ new MutationObserver(later).observe(lb,{childList:true}); lb.addEventListener('change',later); }
  body.addEventListener('change',e=>{ if(e.target&&e.target.classList&&e.target.classList.contains('i-name'))later(); });
  const v=document.getElementById('vendor');
  if(v)v.addEventListener('change',()=>{_ifr=null;later();});  // 使用者自己換廠牌後，前一次改名的對照與復原失效
  box.addEventListener('click',e=>{
    const b=e.target&&e.target.closest?e.target.closest('button[data-ifr]'):null;
    if(!b)return;
    if(b.getAttribute('data-ifr')==='go')ifrApply(); else ifrUndo();
  });
  later();
})();
window.ifrRender=ifrRender;

// Ctrl／⌘＋Enter 在貼上框直接開始（UX24）；按鈕加提示與 aria-keyshortcuts
(function () {
  var ta = document.getElementById('import-text'), btn = document.querySelector('button[onclick="parseAndImport()"]');
  if (!ta) return;
  ta.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); parseAndImport(); }
  });
  if (btn) { btn.setAttribute('aria-keyshortcuts', 'Control+Enter Meta+Enter'); btn.title = (btn.title ? btn.title + ' ' : '') + '(Ctrl/⌘+Enter)'; }
})();
// 共用快捷鍵（XN217）：Ctrl+Enter 產生設定（匯入貼上框內仍是匯入）
tkShortcuts({ run: function () { generate(); } });

// 背景切換（UX97）：9 頁共用，設定存在 localStorage（cw_bg／cw_bg_img／cw_bg_fade，入口頁 WS_KEYS settings 群組）
// 內建圖案（nodes／dots／circuit）是 css/toolkit-common.css 的內嵌 SVG；custom 為使用者上傳、在瀏覽器縮小後的 data URL，只存本機
// 開頁時在 <html> 設 data-tk-bg；切換 UI 由 toolkit-common.js 的 tkFillToolsNav() 呼叫 window.tkBgMenu(panel) 加在 🧭 選單底部
// 同一個選單另有字級（XN313，cw_scale：sm／md／lg，以 html zoom 整頁縮放）與減少動態（XN314，cw_motion：auto 跟系統／reduce）
(function () {
  'use strict';
  var BG_LIST = ['nodes', 'dots', 'circuit', 'plain', 'custom'];
  var BG_DEFAULT = 'nodes', FADE_DEFAULT = 85, IMG_MAX = 2000000, IMG_TARGET = 1500000, IMG_EDGE = 1600;
  var IMG_RE = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;
  var SCALE_LIST = ['sm', 'md', 'lg'], MOTION_LIST = ['auto', 'reduce'];

  // 逐欄驗證；不合格的欄位退回預設（img 不合格為空字串，bg 為 custom 但沒有圖時退回預設圖案）
  function tkBgSanitize(o) {
    o = o && typeof o === 'object' ? o : {};
    var bg = BG_LIST.indexOf(o.bg) >= 0 ? o.bg : BG_DEFAULT;
    var f = Number(o.fade), fade = Number.isInteger(f) && f >= 50 && f <= 95 ? f : FADE_DEFAULT;
    var img = typeof o.img === 'string' && o.img.length <= IMG_MAX && IMG_RE.test(o.img) ? o.img : '';
    if (bg === 'custom' && !img) bg = BG_DEFAULT;
    var scale = SCALE_LIST.indexOf(o.scale) >= 0 ? o.scale : 'md';
    var motion = MOTION_LIST.indexOf(o.motion) >= 0 ? o.motion : 'auto';
    return { bg: bg, fade: fade, img: img, scale: scale, motion: motion };
  }
  function get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function load() { return tkBgSanitize({ bg: get('cw_bg'), fade: Number(get('cw_bg_fade')), img: get('cw_bg_img') || '', scale: get('cw_scale'), motion: get('cw_motion') }); }
  function apply(s) {
    var r = document.documentElement;
    r.setAttribute('data-tk-bg', s.bg);
    if (s.bg === 'custom') { r.style.setProperty('--tk-bg-img', 'url("' + s.img + '")'); r.style.setProperty('--tk-bg-fade', s.fade + '%'); }
    else { r.style.removeProperty('--tk-bg-img'); r.style.removeProperty('--tk-bg-fade'); }
    // 標準字級與跟隨系統時不加屬性，頁面維持原狀
    if (s.scale === 'md') r.removeAttribute('data-tk-scale'); else r.setAttribute('data-tk-scale', s.scale);
    if (s.motion === 'auto') r.removeAttribute('data-tk-motion'); else r.setAttribute('data-tk-motion', s.motion);
  }
  // 寫入失敗（容量不足、私密瀏覽）回傳 false
  function bgSave(bgKey, v) { try { if (v == null) localStorage.removeItem(bgKey); else localStorage.setItem(bgKey, String(v)); return true; } catch (e) { return false; } }

  var TK_BG_TEXT = {
    zhTW: { scale: '字級', sm: '小', md: '標準', lg: '大', motion: '減少動態', motion_tip: '關閉動畫與轉場效果；未開啟時依系統設定', title: '背景', nodes: '網路節點', dots: '點陣', circuit: '電路板', plain: '純色', custom: '自訂圖片', upload: '上傳圖片…', fade: '淡化', clear: '移除自訂圖片', too_big: '圖片壓縮後仍太大，請換一張較小的圖片', bad: '無法讀取這個檔案，請選擇 PNG、JPEG 或 WebP 圖片', full: '瀏覽器儲存空間不足，無法保存圖片', local: '圖片只存在這個瀏覽器' },
    en: { scale: 'Text size', sm: 'Small', md: 'Standard', lg: 'Large', motion: 'Reduce motion', motion_tip: 'Turns off animations and transitions; when off, follows the system setting', title: 'Background', nodes: 'Network nodes', dots: 'Dots', circuit: 'Circuit', plain: 'Plain', custom: 'Custom image', upload: 'Upload image…', fade: 'Fade', clear: 'Remove custom image', too_big: 'The image is still too large after compression; pick a smaller one', bad: 'Could not read this file; choose a PNG, JPEG or WebP image', full: 'Not enough browser storage to keep the image', local: 'The image stays in this browser only' },
    ja: { scale: '文字サイズ', sm: '小', md: '標準', lg: '大', motion: '動きを減らす', motion_tip: 'アニメーションと切り替え効果をオフにします。オフのときはシステム設定に従います', title: '背景', nodes: 'ネットワーク', dots: 'ドット', circuit: '回路', plain: '無地', custom: 'カスタム画像', upload: '画像をアップロード…', fade: '薄さ', clear: 'カスタム画像を削除', too_big: '圧縮後も画像が大きすぎます。小さい画像を選んでください', bad: 'このファイルを読み込めません。PNG・JPEG・WebP 画像を選んでください', full: 'ブラウザの保存容量が足りず、画像を保存できません', local: '画像はこのブラウザにのみ保存されます' }
  };
  function txt() {
    var l = (document.documentElement && document.documentElement.lang) || '';
    var fb = typeof TK_LANG_FALLBACK === 'object' && TK_LANG_FALLBACK ? TK_LANG_FALLBACK[l] : '';
    var code = /^ja/i.test(l) ? 'ja' : /^zh/i.test(l) ? 'zhTW' : (fb === 'zhTW' ? 'zhTW' : 'en');
    return TK_BG_TEXT[code];
  }

  // 圖片縮到長邊 IMG_EDGE 內轉 JPEG；太大時逐步降品質，仍超過 IMG_TARGET 回傳 null
  function shrink(file, done) {
    var url = URL.createObjectURL(file), im = new Image();
    im.onload = function () {
      URL.revokeObjectURL(url);
      var k = Math.min(1, IMG_EDGE / Math.max(im.naturalWidth, im.naturalHeight)), c = document.createElement('canvas');
      c.width = Math.max(1, Math.round(im.naturalWidth * k)); c.height = Math.max(1, Math.round(im.naturalHeight * k));
      c.getContext('2d').drawImage(im, 0, 0, c.width, c.height);
      var q = [0.8, 0.65, 0.5, 0.35], out = null;
      for (var i = 0; i < q.length; i++) { var d = c.toDataURL('image/jpeg', q[i]); if (d.length <= IMG_TARGET) { out = d; break; } }
      done(out ? { img: out } : { err: 'too_big' });
    };
    im.onerror = function () { URL.revokeObjectURL(url); done({ err: 'bad' }); };
    im.src = url;
  }

  function setBg(bg) { bgSave('cw_bg', bg); apply(load()); }

  // 🧭 選單底部的背景列；每次開選單重建，事件都綁在這次建立的元素上
  function tkBgMenu(panel) {
    if (!panel) return;
    var T = txt(), s = load(), box = document.createElement('div');
    box.className = 'tk-bg-menu';
    // 字級（XN313）與減少動態（XN314）
    var sh = document.createElement('div'); sh.className = 'tk-bg-title'; sh.textContent = T.scale; box.appendChild(sh);
    var srow = document.createElement('div'); srow.className = 'tk-bg-row'; box.appendChild(srow);
    SCALE_LIST.forEach(function (k) {
      var b = document.createElement('button'); b.type = 'button'; b.className = 'tk-bg-opt' + (s.scale === k ? ' on' : '');
      b.setAttribute('data-tk-scale-opt', k); b.setAttribute('aria-pressed', s.scale === k ? 'true' : 'false'); b.textContent = T[k];
      b.addEventListener('click', function (e) { e.stopPropagation(); bgSave('cw_scale', k === 'md' ? null : k); apply(load()); tkBgRefresh(panel); });
      srow.appendChild(b);
    });
    var mv = document.createElement('button'); mv.type = 'button'; mv.className = 'tk-bg-opt' + (s.motion === 'reduce' ? ' on' : '');
    mv.setAttribute('data-tk-motion-opt', ''); mv.setAttribute('aria-pressed', s.motion === 'reduce' ? 'true' : 'false'); mv.textContent = T.motion; mv.title = T.motion_tip;
    mv.addEventListener('click', function (e) { e.stopPropagation(); bgSave('cw_motion', load().motion === 'reduce' ? null : 'reduce'); apply(load()); tkBgRefresh(panel); });
    srow.appendChild(mv);
    var h = document.createElement('div'); h.className = 'tk-bg-title'; h.textContent = T.title; box.appendChild(h);
    var row = document.createElement('div'); row.className = 'tk-bg-row'; box.appendChild(row);
    BG_LIST.forEach(function (k) {
      if (k === 'custom' && !s.img) return;
      var b = document.createElement('button'); b.type = 'button'; b.className = 'tk-bg-opt' + (s.bg === k ? ' on' : '');
      b.setAttribute('data-tk-bg-opt', k); b.setAttribute('aria-pressed', s.bg === k ? 'true' : 'false'); b.textContent = T[k];
      b.addEventListener('click', function (e) { e.stopPropagation(); setBg(k); tkBgRefresh(panel); });
      row.appendChild(b);
    });
    var up = document.createElement('label'); up.className = 'tk-bg-opt tk-bg-up'; up.textContent = T.upload; up.title = T.local;
    var fi = document.createElement('input'); fi.type = 'file'; fi.accept = 'image/png,image/jpeg,image/webp'; fi.hidden = true; fi.setAttribute('data-tk-bg-file', '');
    up.appendChild(fi); row.appendChild(up);
    var msg = document.createElement('div'); msg.className = 'tk-bg-msg'; msg.setAttribute('role', 'status');
    fi.addEventListener('change', function () {
      var f = fi.files && fi.files[0]; if (!f) return;
      if (!/^image\/(png|jpeg|webp)$/.test(f.type)) { msg.textContent = T.bad; return; }
      shrink(f, function (r) {
        if (r.err) { msg.textContent = T[r.err]; return; }
        if (!bgSave('cw_bg_img', r.img)) { msg.textContent = T.full; return; }
        setBg('custom'); tkBgRefresh(panel);
      });
    });
    if (s.img) {
      var fr = document.createElement('label'); fr.className = 'tk-bg-fade'; fr.textContent = T.fade + ' ';
      var rg = document.createElement('input'); rg.type = 'range'; rg.min = '50'; rg.max = '95'; rg.step = '5'; rg.value = String(s.fade); rg.setAttribute('data-tk-bg-fade', '');
      rg.disabled = s.bg !== 'custom';
      rg.addEventListener('input', function () { bgSave('cw_bg_fade', rg.value); apply(load()); });
      fr.appendChild(rg); box.appendChild(fr);
      var cl = document.createElement('button'); cl.type = 'button'; cl.className = 'tk-bg-clear'; cl.textContent = T.clear; cl.setAttribute('data-tk-bg-clear', '');
      cl.addEventListener('click', function (e) { e.stopPropagation(); bgSave('cw_bg_img', null); if (load().bg !== 'custom' && get('cw_bg') === 'custom') bgSave('cw_bg', BG_DEFAULT); apply(load()); tkBgRefresh(panel); });
      box.appendChild(cl);
    }
    box.appendChild(msg);
    // 選單內點擊不收起選單（toolkit-common 以捕獲階段判斷「點外面」，這裡只擋冒泡到頁面自己的處理）
    box.addEventListener('click', function (e) { e.stopPropagation(); });
    panel.appendChild(box);
  }
  function tkBgRefresh(panel) { var o = panel.querySelector('.tk-bg-menu'); if (o) o.remove(); tkBgMenu(panel); }

  // 其他分頁改了設定時同步
  window.addEventListener('storage', function (e) { if (e.key && /^cw_(bg|scale|motion)/.test(e.key)) apply(load()); });
  apply(load());
  window.tkBgSanitize = tkBgSanitize;
  window.tkBgMenu = tkBgMenu;
  window.tkBgApply = function () { apply(load()); };
  // 目前的整頁縮放倍率：浮動面板以 getBoundingClientRect 的座標寫回 left／top 前要除以它，否則會被放大兩次
  window.tkZoom = function () { var z = parseFloat(getComputedStyle(document.documentElement).zoom); return z > 0 ? z : 1; };
  // 系統或選單要求減少動態時為真（JS 產生的動畫，如 Matrix 雨，據此略過）
  window.tkReducedMotion = function () {
    if (document.documentElement.getAttribute('data-tk-motion') === 'reduce') return true;
    try { return !!(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches); } catch (e) { return false; }
  };
})();

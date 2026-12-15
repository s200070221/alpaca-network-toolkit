// 手機寬度表格改卡片（UX94）：表單內各設定表格（排除每埠一列的介面表）依 thead 欄序
// 替每個 td 設 data-label，CSS 在 ≤720px 時把每列排成卡片、標籤顯示在輸入框上方。
// 新增列與切換語言（th 文字改變）都由 MutationObserver 觸發重算，不必改各個 add*Row。
(function () {
  'use strict';
  const SKIP = new Set(['iface-table', 'capability-matrix-table']);
  // th 文字去掉提示符號（ⓘ 等）與前後空白
  const thText = th => (th.textContent || '').replace(/ⓘ/g, '').trim();
  function label(table) {
    const ths = table.tHead ? [...table.tHead.querySelectorAll('th')] : [];
    const names = ths.map(thText);
    [...table.tBodies].forEach(tb => [...tb.rows].forEach(tr => [...tr.cells].forEach((td, i) => {
      const n = names[i] || '';
      if (td.getAttribute('data-label') !== n) { if (n) td.setAttribute('data-label', n); else td.removeAttribute('data-label'); }
    })));
  }
  function init() {
    const tables = [...document.querySelectorAll('table')].filter(t => !SKIP.has(t.id) && t.tHead && [...t.tBodies].some(b => /-body$/.test(b.id || '')));
    tables.forEach(t => {
      t.classList.add('card-rows');
      label(t);
      let pending = false;
      new MutationObserver(() => {
        if (pending) return;
        pending = true;
        requestAnimationFrame(() => { pending = false; label(t); });
      }).observe(t, { childList: true, subtree: true, characterData: true });
    });
  }
  if (typeof window === 'undefined' || typeof document === 'undefined' || !window.MutationObserver) return;   // Node 測試串接頁面 script 時沒有 DOM
  window.swCardRowsLabel = label;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();

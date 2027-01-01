(function(){
  var css = '.rl-chip{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.04em;padding:2px 8px;border-radius:999px;background:#eef2f8;color:#1e3a5f;white-space:nowrap}'
   + '.rl-chip.pt{background:#e8f1ff;color:#1d4ed8}.rl-chip.dev{background:#ecfdf3;color:#047857}.rl-chip.tiso{background:#fff4e5;color:#b45309}'
   + '.rl-chip.itao{background:#f3e8ff;color:#6d28d9}.rl-chip.ciso{background:#0f2a4a;color:#fff}.rl-chip.iso{background:#fde8e8;color:#b91c1c}'
   + '.rl-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:14px 0 18px}'
   + '.rl-card{border:1px solid #e3e8f0;border-radius:10px;padding:12px}.rl-card b{display:block;font-size:22px;margin:6px 0 2px}'
   + '.rl-card span{font-size:12px;color:#5b6b80}.rl-note{font-size:13px;color:#5b6b80;margin-top:8px}';
  // The section itself is a <template> in sample-report.html
  function inject(){
    var s6 = document.getElementById('s6');
    if (!s6 || document.getElementById('s-roles')) return !!s6;
    var st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);
    s6.parentNode.insertBefore(document.getElementById('roles-section').content.cloneNode(true), s6);
    var n = s6.querySelector('.n'); if (n) n.textContent = '7';
    return true;
  }
  if (!inject()) {
    var mo = new MutationObserver(function(){ if (inject()) mo.disconnect(); });
    mo.observe(document.documentElement, {childList:true, subtree:true});
  }
})();
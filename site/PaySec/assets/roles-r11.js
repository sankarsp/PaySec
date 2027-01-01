(function(){
  var css = '.rl-chip{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.04em;padding:2px 8px;border-radius:999px;background:#eef2f8;color:#1e3a5f;white-space:nowrap}'
   + '.rl-chip.pt{background:#e8f1ff;color:#1d4ed8}.rl-chip.dev{background:#ecfdf3;color:#047857}.rl-chip.tiso{background:#fff4e5;color:#b45309}'
   + '.rl-chip.itao{background:#f3e8ff;color:#6d28d9}.rl-chip.ciso{background:#0f2a4a;color:#fff}.rl-chip.iso{background:#fde8e8;color:#b91c1c}'
   + '.rl-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:14px 0 18px}'
   + '.rl-card{border:1px solid #e3e8f0;border-radius:10px;padding:12px}.rl-card b{display:block;font-size:22px;margin:6px 0 2px}'
   + '.rl-card span{font-size:12px;color:#5b6b80}.rl-note{font-size:13px;color:#5b6b80;margin-top:8px}';
  var chip = function(k,t){return '<span class="rl-chip '+k+'">'+t+'</span>';};
  var PT=chip('pt','Security tester'),DEV=chip('dev','Dev'),TISO=chip('tiso','TISO'),ITAO=chip('itao','ITAO'),ISO=chip('iso','ISO'),CISO=chip('ciso','CISO');
  var html = ''
  + '<div id="s-roles" class="secnum"><span class="n">6</span><h2>Roles &amp; sign-off</h2></div>'
  + '<p class="lead">The same report, seen by each role. Six people share the sign-off, no one can sign two steps of the same finding, and the CISO does the final audit of every critical and high. Names below are fictional.</p>'
  + '<div class="rl-grid">'
  +  '<div class="rl-card">'+PT+'<b>47</b><span>found and validated · 28 re-tested and passed</span></div>'
  +  '<div class="rl-card">'+DEV+'<b>28</b><span>fixes submitted · 13 scheduled within 30 working days</span></div>'
  +  '<div class="rl-card">'+TISO+'<b>28</b><span>fixes approved · 1 risk acceptance raised</span></div>'
  +  '<div class="rl-card">'+ITAO+'<b>28</b><span>final sign-offs · go-live approved</span></div>'
  +  '<div class="rl-card">'+CISO+'<b>28</b><span>critical and high audited and closed · final audit signed</span></div>'
  +  '<div class="rl-card">'+ISO+'<b>1</b><span>risk acceptance endorsed · engagement attested</span></div>'
  + '</div>'
  + '<h3>Who does what</h3>'
  + '<table><thead><tr><th>Role</th><th>Who it is</th><th>Accountable for</th><th>Signs in PaySec Review</th></tr></thead><tbody>'
  +  '<tr><td>'+PT+'</td><td>Security tester (A. Rivera)</td><td>Finds and proves each issue; re-tests every fix</td><td class="muted">Identified · Re-test passed / failed · False positive proposed</td></tr>'
  +  '<tr><td>'+DEV+'</td><td>Engineering lead (J. Okafor)</td><td>Fixes the code or configuration and links the change</td><td class="muted">Fix submitted (with PR or change ticket)</td></tr>'
  +  '<tr><td>'+TISO+'</td><td>Technology Information Security Officer (M. Chen)</td><td>Owns the security risk of the application: tracks findings, sets due dates, approves fixes, raises risk acceptances</td><td class="muted">Logged · Fix approved · False positive approved · Risk acceptance raised</td></tr>'
  +  '<tr><td>'+ITAO+'</td><td>IT Application Owner (S. Patel)</td><td>Owns the application; gives final sign-off and accepts residual risk for go-live</td><td class="muted">Final sign-off · Residual risk accepted</td></tr>'
  +  '<tr><td>'+CISO+'</td><td>Chief Information Security Officer (K. Lindqvist)</td><td>Final audit: checks the evidence, re-test and sign-offs on every critical and high, then closes them and signs the final report</td><td class="muted">Final audit passed / sent back to TISO · Final report signed</td></tr>'
  +  '<tr><td>'+ISO+'</td><td>Information Security Officer, second line (R. Haddad)</td><td>Independent oversight: endorses risk acceptances and exceptions, watches overdue criticals, attests the engagement. Does not action findings.</td><td class="muted">Exception endorsed · Critical false positive endorsed · Dismissal challenged · Engagement attested</td></tr>'
  + '</tbody></table>'
  + '<h3>Worked example · F-05 Pull-request workflow runs untrusted code with secrets</h3>'
  + '<table><thead><tr><th>Day</th><th>Role</th><th>Action</th><th>Evidence</th></tr></thead><tbody>'
  +  '<tr><td>Day 1</td><td>'+PT+'</td><td>Identified and reported to TISO (Critical, CVSS 9.3)</td><td class="muted">.github/workflows/ci.yml:3 · fork PR read a test secret</td></tr>'
  +  '<tr><td>Day 1</td><td>'+TISO+'</td><td>Logged; severity confirmed; due in 5 working days; go-live blocked</td><td class="muted">Ticket SEC-1105</td></tr>'
  +  '<tr><td>Day 3</td><td>'+DEV+'</td><td>Fix submitted: moved to the pull_request trigger, actions pinned to a commit</td><td class="muted">PR #491</td></tr>'
  +  '<tr><td>Day 4</td><td>'+PT+'</td><td><span class="pass">Re-test passed</span> — a fork PR can no longer reach secrets. SLA met: 3 of 5 working days used</td><td class="muted">Re-run log attached</td></tr>'
  +  '<tr><td>Day 4</td><td>'+TISO+'</td><td>Fix approved</td><td class="muted">—</td></tr>'
  +  '<tr><td>Day 5</td><td>'+ITAO+'</td><td>Final sign-off — sent to CISO</td><td class="muted">Residual risk: none</td></tr>'
  +  '<tr><td>Day 6</td><td>'+CISO+'</td><td><span class="pass">Final audit passed</span> — closed</td><td class="muted">Audit record F-05 sealed</td></tr>'
  + '</tbody></table>'
  + '<h3>Worked example · risk acceptance for F-34 No in-app runtime protection</h3>'
  + '<p>When a fix cannot land before go-live, the finding is not just left open. It needs three signatures from three different people, and an expiry date.</p>'
  + '<table><thead><tr><th>Step</th><th>Role</th><th>Decision</th><th>Condition</th></tr></thead><tbody>'
  +  '<tr><td>1</td><td>'+TISO+'</td><td>Raises the risk acceptance; compensating control: WAF rules and alerting on the payment API</td><td class="muted">Fix planned within 30 days</td></tr>'
  +  '<tr><td>2</td><td>'+ITAO+'</td><td>Accepts the residual risk for go-live</td><td class="muted">Owner of the business risk</td></tr>'
  +  '<tr><td>3</td><td>'+ISO+'</td><td><span class="part">Endorsed</span> as a time-boxed exception</td><td class="muted">Expires in 90 days; reported in the monthly risk pack</td></tr>'
  + '</tbody></table>'
  + '<h3>Segregation of duties (enforced by the tool)</h3>'
  + '<table><thead><tr><th>Rule</th><th>Why</th></tr></thead><tbody>'
  +  '<tr><td>The Dev who submits a fix cannot re-test it</td><td class="muted">Nobody marks their own work as passed</td></tr>'
  +  '<tr><td>The TISO who approves a fix cannot also close it</td><td class="muted">Approval and closure are separate decisions</td></tr>'
  +  '<tr><td>A risk acceptance needs TISO, ITAO and ISO — three different people</td><td class="muted">No single person can make a risk disappear</td></tr>'
  +  '<tr><td>A false positive needs the Security tester\'s evidence and TISO approval; a Critical also needs the ISO</td><td class="muted">No one can wave away a scanner alert on their own</td></tr>'
  +  '<tr><td>Admins cannot hold a review role</td><td class="muted">Whoever manages the tool cannot sign findings off</td></tr>'
  +  '<tr><td>Every sign-off is written to a tamper-evident audit log</td><td class="muted">Auditors can verify the trail has not been changed</td></tr>'
  + '</tbody></table>'
  + '<p class="rl-note">Sign-off at the end of the engagement — ' + PT + ' ' + DEV + ' ' + TISO + ' ' + ITAO + ' ' + ISO + ' ' + CISO + ' all signed (sample).</p>';
  function inject(){
    var s6 = document.getElementById('s6');
    if (!s6 || document.getElementById('s-roles')) return !!s6;
    var st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);
    var wrap = document.createElement('div'); wrap.innerHTML = html;
    var parent = s6.parentNode;
    while (wrap.firstChild) parent.insertBefore(wrap.firstChild, s6);
    var n = s6.querySelector('.n'); if (n) n.textContent = '7';
    return true;
  }
  if (!inject()) {
    var mo = new MutationObserver(function(){ if (inject()) mo.disconnect(); });
    mo.observe(document.documentElement, {childList:true, subtree:true});
  }
})();
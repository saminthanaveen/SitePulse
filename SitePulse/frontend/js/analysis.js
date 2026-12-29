/** SitePulse enhanced analysis report. Uses only evidence returned by the existing passive analyzer. */
(function () {
  const utils = window.SitePulseUtils || {};
  const CURRENT_KEY = utils.CURRENT_KEY || "sitepulse_current_report";
  const esc = utils.escapeHtml || ((v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])));
  const fmtDate = utils.formatDate || (v => v ? new Date(v).toLocaleString() : "Not available");
  const badgeClass = utils.assessmentBadgeClass || (() => "badge-info");
  const safe = (v, fallback = "Not observed") => (v === null || v === undefined || v === "" ? fallback : v);
  const count = (arr, level) => (arr || []).filter(x => String(x.severity || "").toLowerCase() === level.toLowerCase()).length;

  function loadEntry() {
    const id = new URLSearchParams(location.search).get("id");
    try {
      const history = JSON.parse(localStorage.getItem("sitepulse_history") || "[]");
      if (id) { const found = history.find(x => x.id === id); if (found) return found; }
      return JSON.parse(localStorage.getItem(CURRENT_KEY) || "null");
    } catch { return null; }
  }

  function priority(findings) {
    const rank = { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 };
    return [...(findings || [])].sort((a,b) => (rank[a.severity] ?? 5) - (rank[b.severity] ?? 5));
  }

  function interpretation(report) {
    const s = report.security || {}, o = report.overview || {}, p = report.performance || {}, pr = report.privacy || {};
    const fs = report.findings || [];
    const high = count(fs, "Critical") + count(fs, "High");
    const positives = report.advantages || [];
    const issues = report.disadvantages || [];
    let headline = "The scan did not flag a high-severity configuration issue.";
    if (high) headline = `The scan identified ${high} critical or high-severity item${high === 1 ? "" : "s"} that should be reviewed first.`;
    else if (fs.length) headline = `The scan identified ${fs.length} configuration observation${fs.length === 1 ? "" : "s"} to review and improve.`;
    else if (!o.accessible) headline = "The website did not return a normal accessible response during this scan.";
    const next = priority(fs).slice(0, 3).map(f => f.name);
    if (!next.length && p.suggestions?.length) next.push(p.suggestions[0]);
    if (!next.length && !pr.has_privacy_policy) next.push("Review whether a privacy policy should be published.");
    return { headline, high, positives, issues, next };
  }

  function renderFinding(f, i) {
    const sev = String(f.severity || "Informational").toLowerCase();
    return `<article class="spx-finding spx-sev-${esc(sev)}">
      <div class="spx-finding-head"><div><span class="spx-index">${String(i + 1).padStart(2,"0")}</span><h3>${esc(f.name)}</h3></div><span class="spx-severity">${esc(f.severity || "Informational")}</span></div>
      <p class="spx-finding-desc">${esc(f.description)}</p>
      <div class="spx-finding-grid">
        <div><b>Why this matters</b><p>${esc(f.why_it_matters)}</p></div>
        <div><b>Potential impact</b><p>${esc(f.possible_impact)}</p></div>
        <div class="spx-remedy"><b>Recommended action</b><p>${esc(f.remediation)}</p></div>
      </div>
      <div class="spx-finding-foot">Category: ${esc(f.category || "General configuration")}</div>
    </article>`;
  }

  function renderHeaders(headers) {
    return (headers || []).map(h => `<div class="spx-header-row"><div><b>${esc(h.header)}</b><small>${esc(h.meaning)}</small></div><span class="spx-state ${h.configured ? "is-ok" : "is-missing"}">${h.configured ? "Present" : "Missing"}</span><code>${esc(h.value)}</code>${!h.configured ? `<p class="spx-recommend">Suggested: <code>${esc(h.recommended)}</code></p>` : ""}</div>`).join("") || `<p class="spx-muted">No header observations were returned.</p>`;
  }

  function render(entry) {
    const r = entry.report || {}, o = r.overview || {}, s = r.security || {}, tls = s.tls || {}, p = r.performance || {}, pr = r.privacy || {};
    const fs = priority(r.findings || []), recs = r.recommendations || [], tech = r.technologies || [];
    const insight = interpretation(r);
    const score = Number(s.score || 0);
    const scoreLabel = score >= 80 ? "Strong" : score >= 60 ? "Moderate" : score >= 40 ? "Needs improvement" : "High risk";
    const root = document.getElementById("report-root");
    root.innerHTML = `<div class="spx-report">
      <section class="spx-hero"><div class="container">
        <div class="spx-crumb">SITEPULSE <span>/</span> WEBSITE INTELLIGENCE REPORT</div>
        <div class="spx-hero-line"><div><div class="spx-statusline"><span class="spx-dot ${o.accessible ? "" : "is-alert"}"></span>${o.accessible ? "Website responded" : "Response needs review"}<span>•</span>${esc(fmtDate(r.analyzed_at))}</div><h1>${esc(safe(o.title, "Website analysis"))}</h1><a class="spx-url" href="${esc(o.final_url || "#")}" target="_blank" rel="noopener noreferrer">${esc(o.final_url || "URL unavailable")}</a></div>
        <div class="spx-actions"><button id="download-pdf-btn" class="btn-primary">Export report / PDF</button><a class="btn-secondary" href="index.html">New scan</a></div></div>
        <div class="spx-executive"><div class="spx-score"><div class="spx-score-number">${esc(score)}<small>/100</small></div><div class="spx-score-label">Security configuration score</div><span class="spx-score-tag">${esc(scoreLabel)}</span></div>
          <div class="spx-summary"><div class="spx-eyebrow">EXECUTIVE SUMMARY</div><h2>${esc(insight.headline)}</h2><p>This report summarizes publicly observable website configuration signals. It is not an exploit test, penetration test, or full vulnerability assessment.</p><div class="spx-summary-points"><span>✓ ${esc((r.advantages || []).length)} positive indicators</span><span>! ${esc(fs.length)} findings</span><span>↗ ${esc(recs.length)} recommended actions</span></div></div></div>
      </div></section>
      <div class="container spx-content">
        <section class="spx-section"><div class="spx-section-title"><div><span>01 / AT A GLANCE</span><h2>Website health snapshot</h2></div><p>Key signals collected during this scan.</p></div>
          <div class="spx-metrics"><div><small>HTTP response</small><b>${esc(o.status_code)} ${esc(o.status_text)}</b><em>${o.accessible ? "Accessible" : "Check response"}</em></div><div><small>Server response time</small><b>${esc(p.response_time_ms ?? o.response_time_ms)} ms</b><em>Single request measurement</em></div><div><small>Security headers</small><b>${esc(s.headers_configured_count ?? 0)} / ${esc(s.headers_total_count ?? (s.headers || []).length)}</b><em>Protective headers detected</em></div><div><small>Transport security</small><b>${s.https_enabled ? "HTTPS" : "HTTP"}</b><em>${tls.valid ? "TLS certificate valid" : esc(tls.error || "TLS not validated")}</em></div><div><small>Privacy policy</small><b>${pr.has_privacy_policy ? "Detected" : "Not detected"}</b><em>Landing-page link check</em></div><div><small>Detected technologies</small><b>${tech.length}</b><em>Public technology signals</em></div></div>
        </section>
        <section class="spx-section"><div class="spx-section-title"><div><span>02 / WHAT WE FOUND</span><h2>Strengths &amp; improvement areas</h2></div></div><div class="spx-two-col"><div class="spx-insight-card spx-good"><h3><span>+</span> Positive indicators <b>${(r.advantages || []).length}</b></h3>${(r.advantages || []).length ? `<ul>${r.advantages.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>` : `<p>No notable positive indicators were recorded by the current checks.</p>`}</div><div class="spx-insight-card spx-watch"><h3><span>!</span> Areas to improve <b>${(r.disadvantages || []).length}</b></h3>${(r.disadvantages || []).length ? `<ul>${r.disadvantages.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>` : `<p>No disadvantages were recorded by the current checks.</p>`}</div></div></section>
        <section class="spx-section"><div class="spx-section-title"><div><span>03 / PRIORITIZED RISK REGISTER</span><h2>Findings that need attention</h2></div><p>Highest severity appears first.</p></div><div class="spx-risk-counts"><span class="critical">Critical <b>${count(fs,"Critical")}</b></span><span class="high">High <b>${count(fs,"High")}</b></span><span class="medium">Medium <b>${count(fs,"Medium")}</b></span><span class="low">Low <b>${count(fs,"Low")}</b></span><span class="info">Info <b>${count(fs,"Informational")}</b></span></div>${fs.length ? fs.map(renderFinding).join("") : `<div class="spx-empty-card"><b>No findings were flagged by the passive checks.</b><p>This does not prove that the website has no vulnerabilities.</p></div>`}</section>
        <section class="spx-section"><div class="spx-section-title"><div><span>04 / SECURITY CONFIGURATION</span><h2>Transport &amp; browser protections</h2></div></div><div class="spx-panel"><h3>TLS certificate</h3><div class="spx-detail-grid"><div><small>HTTPS</small><b>${s.https_enabled ? "Enabled" : "Not enabled"}</b></div><div><small>Certificate validation</small><b>${tls.valid ? "Valid" : "Not valid / unavailable"}</b></div><div><small>Protocol</small><b>${esc(tls.protocol || "Not available")}</b></div><div><small>Days remaining</small><b>${esc(tls.days_remaining ?? "Not available")}</b></div><div><small>Issuer</small><b>${esc(tls.issuer?.commonName || tls.issuer?.organizationName || "Not available")}</b></div><div><small>Expiry</small><b>${esc(tls.valid_to || "Not available")}</b></div></div></div><div class="spx-panel"><h3>HTTP security headers</h3>${renderHeaders(s.headers)}</div></section>
        <section class="spx-section"><div class="spx-section-title"><div><span>05 / PERFORMANCE &amp; DELIVERY</span><h2>Performance observations</h2></div><p>These are passive HTTP measurements, not Lighthouse scores.</p></div><div class="spx-metrics spx-performance"><div><small>HTML response size</small><b>${esc(p.page_size_kb)} KB</b><em>${esc(p.page_size_bytes)} bytes</em></div><div><small>Content compression</small><b>${esc(p.content_encoding)}</b><em>Response header</em></div><div><small>Cache policy</small><b>${esc(p.cache_control)}</b><em>Cache-Control header</em></div><div><small>Page assets observed</small><b>${esc(p.external_scripts)} scripts · ${esc(p.stylesheets)} styles</b><em>${esc(p.images)} images</em></div></div><div class="spx-advice-list">${(p.suggestions || []).map((x,i)=>`<div><span>${i+1}</span><p>${esc(x)}</p></div>`).join("")}</div><p class="spx-note">${esc(p.scope_note || "Measurements are based on a single passive HTTP fetch.")}</p></section>
        <section class="spx-section"><div class="spx-section-title"><div><span>06 / PRIVACY &amp; TECHNOLOGY</span><h2>Trust signals and detected stack</h2></div></div><div class="spx-two-col"><div class="spx-panel"><h3>Privacy &amp; disclosure</h3><dl class="spx-dl"><dt>Privacy policy</dt><dd>${pr.has_privacy_policy ? "Detected" : "Not detected"}</dd><dt>Terms of service</dt><dd>${pr.has_terms ? "Detected" : "Not detected"}</dd><dt>Contact information</dt><dd>${pr.public_contact_emails?.length ? esc(pr.public_contact_emails.join(", ")) : pr.has_contact_page ? "Contact page link detected" : "Not detected"}</dd><dt>security.txt</dt><dd>${pr.security_txt?.available ? "Available" : "Not found"}</dd><dt>Cookies observed</dt><dd>${esc(pr.cookies_observed ?? (pr.cookies || []).length)}</dd></dl></div><div class="spx-panel"><h3>Technology signals</h3>${tech.length ? tech.map(t=>`<div class="spx-tech"><b>${esc(t.name)}</b><span>${esc(t.category)} · ${esc(t.confidence)} confidence</span><small>Evidence: ${esc(t.evidence)}</small></div>`).join("") : `<p class="spx-muted">No specific technologies were reliably identified from the available public signals.</p>`}</div></div></section>
        <section class="spx-section"><div class="spx-section-title"><div><span>07 / ACTION PLAN</span><h2>What to fix next</h2></div><p>Use this checklist to track remediation.</p></div><div class="spx-action-plan">${recs.length ? recs.map((rec,i)=>`<label class="spx-action"><input type="checkbox" id="spx-rec-${i}"><span class="spx-action-check"></span><span class="spx-action-body"><b>${esc(rec.title)}</b><small>${esc(rec.action)}</small></span><span class="spx-priority">${esc(rec.priority)}</span></label>`).join("") : `<p>No recommended actions were generated for this scan.</p>`}</div></section>
        <section class="spx-section spx-method"><h2>How to read this report</h2><p>The security score is a configuration score based on the checks implemented by SitePulse, including HTTPS, TLS, selected security headers, cookie flags and mixed-content observations. It is not a probability that a site is safe. Findings describe observed configuration weaknesses and should be manually validated by the website owner.</p><p><b>Scope limitation:</b> ${esc(r.disclaimer || "Passive analysis only; the scan does not perform intrusive testing.")}</p></section>
      </div></div>`;
    document.getElementById("download-pdf-btn")?.addEventListener("click", () => window.print());
  }

  document.addEventListener("DOMContentLoaded", () => {
    const entry = loadEntry();
    if (entry?.report) render(entry);
  });
})();

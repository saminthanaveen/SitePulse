/**
 * SitePulse – Analysis Report Dashboard Renderer
 */

(function () {
  const {
    CURRENT_KEY,
    escapeHtml,
    getHistory,
    assessmentBadgeClass,
    formatDate,
  } = window.SitePulseUtils;

  function loadTargetEntry() {
    const params = new URLSearchParams(window.location.search);
    const id = params.get("id");
    if (id) {
      const match = getHistory().find((item) => item.id === id);
      if (match) return match;
    }
    try {
      const raw = localStorage.getItem(CURRENT_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function severityBadge(sev) {
    const s = (sev || "Informational").toLowerCase();
    return `<span class="badge badge-${escapeHtml(s)}">${escapeHtml(sev)}</span>`;
  }

  function renderSeverityBars(findings) {
    const levels = ["Critical", "High", "Medium", "Low", "Informational"];
    const colors = {
      Critical: "#dc2626",
      High: "#ef4444",
      Medium: "#d97706",
      Low: "#1d4ed8",
      Informational: "#94a3b8",
    };
    const counts = {};
    levels.forEach((l) => (counts[l] = 0));
    findings.forEach((f) => {
      if (counts[f.severity] !== undefined) counts[f.severity]++;
    });
    const maxVal = Math.max(1, ...Object.values(counts));

    return `
      <div class="sev-bars">
        ${levels
          .map((lvl) => {
            const pct = Math.round((counts[lvl] / maxVal) * 100);
            return `
              <div class="sev-row">
                <span>${lvl}</span>
                <div class="sev-track">
                  <div class="sev-fill" style="width:${pct}%; background:${colors[lvl]};"></div>
                </div>
                <span style="text-align:right; color:var(--text-secondary);">${counts[lvl]}</span>
              </div>`;
          })
          .join("")}
      </div>`;
  }

  function renderReport(entry) {
    const root = document.getElementById("report-root");
    const r = entry.report;
    const ov = r.overview;
    const sec = r.security;
    const tls = sec.tls || {};
    const perf = r.performance;
    const priv = r.privacy;

    const circumference = 2 * Math.PI * 56;
    const dashOffset = circumference - (sec.score / 100) * circumference;
    const gaugeColor =
      sec.score >= 80 ? "#10b981" : sec.score >= 60 ? "#1d4ed8" : sec.score >= 40 ? "#d97706" : "#dc2626";

    root.innerHTML = `
      <section class="dashboard-top">
        <div class="container">
          <div class="summary-banner">
            <div class="summary-site">
              <div style="display:flex; align-items:center; gap:0.65rem; flex-wrap:wrap; margin-bottom:0.35rem;">
                <span class="badge ${assessmentBadgeClass(sec.assessment)}">${escapeHtml(sec.assessment)}</span>
                <span class="badge badge-info">HTTP ${escapeHtml(ov.status_code)} ${escapeHtml(ov.status_text)}</span>
                <span style="font-size:0.82rem; color:var(--text-muted);">Analyzed ${escapeHtml(formatDate(r.analyzed_at))}</span>
              </div>
              <h1>${escapeHtml(ov.title)}</h1>
              <div class="summary-url">${escapeHtml(ov.final_url)}</div>
            </div>
            <div class="summary-actions">
              <button type="button" class="btn-primary" id="download-pdf-btn">Download PDF Report</button>
              <a href="index.html" class="btn-secondary">New Analysis</a>
            </div>
          </div>

          <div class="score-panel">
            <div class="gauge-card">
              <svg class="gauge-svg" viewBox="0 0 140 140" aria-label="Security Configuration Score">
                <circle class="gauge-bg" cx="70" cy="70" r="56"></circle>
                <circle
                  class="gauge-fill"
                  cx="70"
                  cy="70"
                  r="56"
                  style="stroke:${gaugeColor}; stroke-dasharray:${circumference}; stroke-dashoffset:${dashOffset};"
                ></circle>
                <text x="70" y="68" text-anchor="middle" class="gauge-text">${escapeHtml(sec.score)}</text>
                <text x="70" y="88" text-anchor="middle" class="gauge-sub">OUT OF 100</text>
              </svg>
              <div style="margin-top:0.6rem; font-weight:600;">Security Configuration Score</div>
              <div style="font-size:0.8rem; color:var(--text-muted);">Based on passive header, TLS &amp; cookie checks</div>
            </div>

            <div class="kpi-grid">
              <div class="kpi-card">
                <div class="kpi-label">Transport</div>
                <div class="kpi-value">${sec.https_enabled ? "HTTPS Enabled" : "HTTP Only"}</div>
                <div class="kpi-sub">${tls.valid ? `${escapeHtml(tls.protocol || "TLS")} Valid` : escapeHtml(tls.error || "No TLS")}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Security Headers</div>
                <div class="kpi-value">${escapeHtml(sec.headers_configured_count)} / ${escapeHtml(sec.headers_total_count)}</div>
                <div class="kpi-sub">Key protective headers detected</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Response Time</div>
                <div class="kpi-value">${escapeHtml(perf.response_time_ms)} ms</div>
                <div class="kpi-sub">Page size: ${escapeHtml(perf.page_size_kb)} KB</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Passive Findings</div>
                <div class="kpi-value">${escapeHtml(r.findings.length)}</div>
                <div class="kpi-sub">Configuration &amp; risk observations</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Technologies</div>
                <div class="kpi-value">${escapeHtml(r.technologies.length)}</div>
                <div class="kpi-sub">Publicly detectable signals</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Privacy Policy</div>
                <div class="kpi-value">${priv.has_privacy_policy ? "Detected" : "Not Found"}</div>
                <div class="kpi-sub">security.txt: ${priv.security_txt.available ? "Available" : "Not Found"}</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      <div class="container" style="padding-top:1.75rem;">
        <div class="disclaimer-box">
          <strong>Important Scope Notice:</strong> ${escapeHtml(r.disclaimer)}
        </div>

        <!-- A. Website Overview -->
        <section class="report-block">
          <div class="report-block-header">
            <h2>A. Website Overview</h2>
            <span class="badge badge-${ov.accessible ? "success" : "high"}">${ov.accessible ? "Accessible" : "Restricted / Error Status"}</span>
          </div>
          <table class="kv-table">
            <tr><th>Requested URL</th><td>${escapeHtml(ov.requested_url)}</td></tr>
            <tr><th>Final URL</th><td>${escapeHtml(ov.final_url)}</td></tr>
            <tr><th>Title</th><td>${escapeHtml(ov.title)}</td></tr>
            <tr><th>Meta Description</th><td>${escapeHtml(ov.description)}</td></tr>
            <tr><th>HTTP Status</th><td>${escapeHtml(ov.status_code)} ${escapeHtml(ov.status_text)}</td></tr>
            <tr><th>Response Time</th><td>${escapeHtml(ov.response_time_ms)} ms</td></tr>
            <tr><th>Language / Viewport</th><td>lang="${escapeHtml(ov.language)}" &bull; Mobile Viewport: ${ov.has_viewport ? "Yes" : "No"}</td></tr>
            <tr>
              <th>Redirects (${escapeHtml(ov.redirect_count)})</th>
              <td>
                ${
                  ov.redirect_chain.length
                    ? ov.redirect_chain
                        .map((hop) => `<div>${escapeHtml(hop.status_code)}: ${escapeHtml(hop.from)} &rarr; ${escapeHtml(hop.to)}</div>`)
                        .join("")
                    : "None (direct response)"
                }
              </td>
            </tr>
          </table>
        </section>

        <!-- B & C. Advantages & Disadvantages -->
        <div class="grid-2" style="margin-bottom:1.5rem;">
          <section class="report-block" style="margin-bottom:0;">
            <div class="report-block-header">
              <h2>B. Advantages</h2>
              <span class="badge badge-success">${escapeHtml(r.advantages.length)} Observed</span>
            </div>
            <ul class="list-clean list-pro">
              ${
                r.advantages.length
                  ? r.advantages.map((item) => `<li>${escapeHtml(item)}</li>`).join("")
                  : "<li>No notable positive indicators were detected in this passive fetch.</li>"
              }
            </ul>
          </section>

          <section class="report-block" style="margin-bottom:0;">
            <div class="report-block-header">
              <h2>C. Disadvantages</h2>
              <span class="badge badge-medium">${escapeHtml(r.disadvantages.length)} Observed</span>
            </div>
            <ul class="list-clean list-con">
              ${
                r.disadvantages.length
                  ? r.disadvantages.map((item) => `<li>${escapeHtml(item)}</li>`).join("")
                  : "<li>No major passive disadvantages detected.</li>"
              }
            </ul>
          </section>
        </div>

        <!-- D. Security Analysis -->
        <section class="report-block">
          <div class="report-block-header">
            <h2>D. Security Configuration &amp; TLS</h2>
            <span class="badge badge-info">${escapeHtml(sec.headers_configured_count)}/${escapeHtml(sec.headers_total_count)} Headers</span>
          </div>

          <h3 style="margin-bottom:0.65rem; font-size:1rem;">TLS Certificate Inspection</h3>
          <table class="kv-table" style="margin-bottom:1.35rem;">
            <tr><th>HTTPS Available</th><td>${sec.https_enabled ? "Yes" : "No"}</td></tr>
            <tr><th>Certificate Valid</th><td>${tls.valid ? "Yes (Trusted)" : escapeHtml(tls.error || "No / Unavailable")}</td></tr>
            ${
              tls.available && tls.subject
                ? `
                <tr><th>Protocol &amp; Cipher</th><td>${escapeHtml(tls.protocol || "N/A")} &bull; ${escapeHtml(tls.cipher || "N/A")}</td></tr>
                <tr><th>Issued To (Subject)</th><td>${escapeHtml(tls.subject.commonName || tls.subject.organizationName || "N/A")}</td></tr>
                <tr><th>Issued By (Issuer)</th><td>${escapeHtml(tls.issuer.commonName || tls.issuer.organizationName || "N/A")}</td></tr>
                <tr><th>Validity Period</th><td>${escapeHtml(tls.valid_from || "N/A")} &rarr; ${escapeHtml(tls.valid_to || "N/A")} (${tls.days_remaining !== null ? `${escapeHtml(tls.days_remaining)} days remaining` : "N/A"})</td></tr>
              `
                : ""
            }
          </table>

          <h3 style="margin-bottom:0.65rem; font-size:1rem;">HTTP Security Headers</h3>
          <table class="kv-table">
            ${sec.headers
              .map(
                (h) => `
              <tr>
                <th>
                  <div>${escapeHtml(h.header)}</div>
                  <div style="margin-top:0.3rem;">
                    <span class="badge ${h.configured ? "badge-configured" : "badge-missing"}">
                      ${h.configured ? "Configured" : "Missing"}
                    </span>
                  </div>
                </th>
                <td>
                  <div style="font-family:monospace; font-size:0.84rem; color:var(--accent-blue); margin-bottom:0.35rem;">
                    ${escapeHtml(h.value)}
                  </div>
                  <div style="font-size:0.88rem; color:var(--text-secondary);">${escapeHtml(h.meaning)}</div>
                  ${!h.configured ? `<div style="font-size:0.82rem; color:var(--text-muted); margin-top:0.25rem;">Recommended: <code>${escapeHtml(h.recommended)}</code></div>` : ""}
                </td>
              </tr>`
              )
              .join("")}
          </table>
        </section>

        <!-- E. Potential Vulnerabilities -->
        <section class="report-block">
          <div class="report-block-header">
            <h2>E. Potential Vulnerabilities &amp; Configuration Weaknesses</h2>
            <span class="badge badge-info">${escapeHtml(r.findings.length)} Findings</span>
          </div>

          <div class="card" style="margin-bottom:1.15rem;">
            <h3 style="font-size:0.95rem; margin-bottom:0.75rem;">Findings Breakdown by Severity</h3>
            ${renderSeverityBars(r.findings)}
          </div>

          ${
            r.findings.length
              ? r.findings
                  .map(
                    (f) => `
                  <article class="finding-card">
                    <div class="finding-top">
                      <div class="finding-title">${escapeHtml(f.name)}</div>
                      <div class="finding-meta">
                        <span class="badge badge-info">${escapeHtml(f.category)}</span>
                        ${severityBadge(f.severity)}
                      </div>
                    </div>
                    <p class="finding-detail">${escapeHtml(f.description)}</p>
                    <p class="finding-detail"><strong>Why it matters:</strong> ${escapeHtml(f.why_it_matters)}</p>
                    <p class="finding-detail"><strong>Possible impact:</strong> ${escapeHtml(f.possible_impact)}</p>
                    <p class="finding-detail"><strong>Suggested remediation:</strong> ${escapeHtml(f.remediation)}</p>
                  </article>`
                  )
                  .join("")
              : `<div class="card">No passive configuration weaknesses were flagged in this scan.</div>`
          }
        </section>

        <!-- F & G. Performance & Technology Detection -->
        <div class="grid-2" style="margin-bottom:1.5rem;">
          <section class="report-block" style="margin-bottom:0;">
            <div class="report-block-header">
              <h2>F. Performance Observations</h2>
            </div>
            <table class="kv-table">
              <tr><th>Response Time</th><td>${escapeHtml(perf.response_time_ms)} ms</td></tr>
              <tr><th>Page Size</th><td>${escapeHtml(perf.page_size_kb)} KB (${escapeHtml(perf.page_size_bytes)} bytes)</td></tr>
              <tr><th>Compression</th><td>${escapeHtml(perf.content_encoding)}</td></tr>
              <tr><th>Cache-Control</th><td>${escapeHtml(perf.cache_control)}</td></tr>
              <tr><th>DOM Assets</th><td>${escapeHtml(perf.external_scripts)} scripts, ${escapeHtml(perf.stylesheets)} stylesheets, ${escapeHtml(perf.images)} images</td></tr>
            </table>
            <h3 style="margin:1rem 0 0.5rem; font-size:0.95rem;">Suggestions</h3>
            <ul class="list-clean">
              ${perf.suggestions.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
            </ul>
            <p style="font-size:0.8rem; color:var(--text-muted); margin-top:0.75rem;">${escapeHtml(perf.scope_note)}</p>
          </section>

          <section class="report-block" style="margin-bottom:0;">
            <div class="report-block-header">
              <h2>G. Technology Detection</h2>
            </div>
            ${
              r.technologies.length
                ? `<table class="kv-table">
                    ${r.technologies
                      .map(
                        (t) => `
                      <tr>
                        <th>${escapeHtml(t.name)}</th>
                        <td>
                          <div>${escapeHtml(t.category)} &bull; <span class="badge badge-info">${escapeHtml(t.confidence)} Confidence</span></div>
                          <div style="font-size:0.82rem; color:var(--text-muted); margin-top:0.2rem;">Evidence: ${escapeHtml(t.evidence)}</div>
                        </td>
                      </tr>`
                      )
                      .join("")}
                   </table>`
                : `<p style="color:var(--text-secondary);">No specific frameworks or server technologies could be reliably identified from public headers or HTML signatures.</p>`
            }
          </section>
        </div>

        <!-- H. Privacy Analysis -->
        <section class="report-block">
          <div class="report-block-header">
            <h2>H. Privacy &amp; Trust Observations</h2>
          </div>
          <table class="kv-table">
            <tr>
              <th>Privacy Policy</th>
              <td>${
                priv.has_privacy_policy
                  ? `Detected (${priv.privacy_policy_urls.map((u) => escapeHtml(u)).join(", ")})`
                  : "Not detected on landing page"
              }</td>
            </tr>
            <tr><th>Terms of Service</th><td>${priv.has_terms ? "Link detected" : "Not detected on landing page"}</td></tr>
            <tr><th>Public Contact</th><td>${priv.public_contact_emails.length ? escapeHtml(priv.public_contact_emails.join(", ")) : priv.has_contact_page ? "Contact link detected" : "Not detected"}</td></tr>
            <tr><th>security.txt</th><td>${priv.security_txt.available ? `Available (${escapeHtml(priv.security_txt.url)})` : "Not found at /.well-known/security.txt"}</td></tr>
            <tr>
              <th>Cookies Observed (${escapeHtml(priv.cookies_observed)})</th>
              <td>
                ${
                  priv.cookies.length
                    ? priv.cookies
                        .map(
                          (c) =>
                            `<div><code>${escapeHtml(c.name)}</code> — Secure: ${c.secure ? "Yes" : "No"}, HttpOnly: ${c.httponly ? "Yes" : "No"}, SameSite: ${escapeHtml(c.samesite)}</div>`
                        )
                        .join("")
                    : "No Set-Cookie headers observed on initial response."
                }
              </td>
            </tr>
          </table>
        </section>

        <!-- I. Recommendations -->
        <section class="report-block">
          <div class="report-block-header">
            <h2>I. Recommended Improvements Checklist</h2>
            <span class="badge badge-info">${escapeHtml(r.recommendations.length)} Items</span>
          </div>
          ${
            r.recommendations.length
              ? r.recommendations
                  .map(
                    (rec, i) => `
                  <label class="checklist-item">
                    <input type="checkbox" id="rec-${i}" />
                    <div>
                      <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap; margin-bottom:0.25rem;">
                        <strong>${escapeHtml(rec.title)}</strong>
                        ${severityBadge(rec.priority)}
                      </div>
                      <div style="font-size:0.9rem; color:var(--text-secondary);">${escapeHtml(rec.action)}</div>
                    </div>
                  </label>`
                  )
                  .join("")
              : `<p style="color:var(--text-secondary);">No immediate improvements flagged from passive checks.</p>`
          }
        </section>
      </div>
    `;

    const pdfBtn = document.getElementById("download-pdf-btn");
    if (pdfBtn) {
      pdfBtn.addEventListener("click", () => window.print());
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const entry = loadTargetEntry();
    if (entry && entry.report) {
      renderReport(entry);
    }
  });
})();


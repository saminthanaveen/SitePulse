/**
 * SitePulse – Core Utilities, URL Validation, API Client & Homepage Controller
 */

(function () {
  const HISTORY_KEY = "sitepulse_history";
  const CURRENT_KEY = "sitepulse_current_report";

  function getApiBase() {
    const { protocol, hostname, port } = window.location;
    if (protocol === "file:") {
      return "http://127.0.0.1:5000";
    }
    if ((hostname === "localhost" || hostname === "127.0.0.1") && port && port !== "5000") {
      return "http://127.0.0.1:5000";
    }
    return "";
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function validateUrlClient(raw) {
    const trimmed = (raw || "").trim();
    if (!trimmed) {
      return { valid: false, error: "Please enter a website URL (e.g., https://example.com)." };
    }
    const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch {
      return { valid: false, error: "Invalid URL format. Example: https://example.com" };
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, error: "Only http:// and https:// URLs are supported." };
    }
    const host = parsed.hostname.toLowerCase();
    if (
      !host ||
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host.endsWith(".local") ||
      host.endsWith(".internal")
    ) {
      return { valid: false, error: "Local or private hostnames cannot be analyzed." };
    }
    return { valid: true, url: parsed.href };
  }

  function getHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveToHistory(report) {
    const history = getHistory();
    const entry = {
      id: `ws_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      url: report.overview.final_url,
      title: report.overview.title,
      analyzed_at: report.analyzed_at,
      score: report.security.score,
      assessment: report.security.assessment,
      report,
    };
    const updated = [entry, ...history].slice(0, 25);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
    localStorage.setItem(CURRENT_KEY, JSON.stringify(entry));
    return entry;
  }

  function assessmentBadgeClass(assessment) {
    const norm = (assessment || "").toLowerCase().replace(/\s+/g, "-");
    if (norm === "strong") return "badge-strong";
    if (norm === "moderate") return "badge-moderate";
    if (norm === "needs-improvement") return "badge-needs-improvement";
    return "badge-high-risk";
  }

  function formatDate(iso) {
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso || "";
    }
  }

  async function checkBackendStatus() {
    const dot = document.getElementById("status-dot");
    const text = document.getElementById("status-text");
    if (!dot || !text) return;
    try {
      const res = await fetch(`${getApiBase()}/api/health`, { method: "GET" });
      if (res.ok) {
        dot.className = "status-dot online";
        text.textContent = "Analyzer Online";
      } else {
        throw new Error("Offline");
      }
    } catch {
      dot.className = "status-dot offline";
      text.textContent = "Backend Offline";
    }
  }

  function renderRecentHistory() {
    const container = document.getElementById("recent-history-list");
    if (!container) return;
    const history = getHistory().slice(0, 5);
    if (history.length === 0) {
      container.innerHTML = `
        <div class="card" style="text-align:center; color:var(--text-secondary);">
          No analyses yet. Enter a public website URL above to generate your first report.
        </div>`;
      return;
    }

    container.innerHTML = history
      .map(
        (item) => `
        <div class="history-row">
          <div>
            <div class="history-url">${escapeHtml(item.url)}</div>
            <div class="history-meta">${escapeHtml(item.title)} &bull; ${escapeHtml(formatDate(item.analyzed_at))}</div>
          </div>
          <div style="display:flex; align-items:center; gap:0.75rem;">
            <span class="badge ${assessmentBadgeClass(item.assessment)}">
              ${escapeHtml(item.assessment)} (${escapeHtml(item.score)}/100)
            </span>
            <a href="analysis.html?id=${encodeURIComponent(item.id)}" class="btn-secondary">View Report</a>
          </div>
        </div>`
      )
      .join("");
  }

  function initHomepage() {
    const form = document.getElementById("analyze-form");
    const input = document.getElementById("url-input");
    const btn = document.getElementById("analyze-btn");
    const errBox = document.getElementById("error-banner");
    const loadingPanel = document.getElementById("loading-panel");
    const loadingStep = document.getElementById("loading-step");
    const loadingBar = document.getElementById("loading-bar");
    const loadingPct = document.getElementById("loading-pct");

    if (!form) return;

    document.querySelectorAll(".pill-btn").forEach((pill) => {
      pill.addEventListener("click", () => {
        input.value = pill.getAttribute("data-url") || "";
        errBox.classList.remove("visible");
        input.focus();
      });
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.classList.remove("visible");

      const check = validateUrlClient(input.value);
      if (!check.valid) {
        errBox.textContent = check.error;
        errBox.classList.add("visible");
        return;
      }

      btn.disabled = true;
      btn.textContent = "Analyzing...";
      loadingPanel.classList.add("visible");

      const steps = [
        { pct: 25, text: "Validating URL and public DNS resolution..." },
        { pct: 50, text: "Inspecting HTTP headers and TLS certificate..." },
        { pct: 75, text: "Checking privacy indicators and technologies..." },
        { pct: 90, text: "Generating passive intelligence report..." },
      ];
      let stepIdx = 0;
      const timer = setInterval(() => {
        if (stepIdx < steps.length) {
          loadingBar.style.width = `${steps[stepIdx].pct}%`;
          loadingPct.textContent = `${steps[stepIdx].pct}%`;
          loadingStep.textContent = steps[stepIdx].text;
          stepIdx++;
        }
      }, 650);

      try {
        const res = await fetch(`${getApiBase()}/api/analyze`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: check.url }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          throw new Error(data.error || "Analysis failed. Please check the URL and try again.");
        }
        loadingBar.style.width = "100%";
        loadingPct.textContent = "100%";
        loadingStep.textContent = "Report ready! Opening dashboard...";
        const saved = saveToHistory(data.report);
        window.location.href = `analysis.html?id=${encodeURIComponent(saved.id)}`;
      } catch (err) {
        errBox.textContent =
          err.message === "Failed to fetch"
            ? "Cannot connect to the SitePulse Python backend (http://127.0.0.1:5000). Please start backend/app.py first."
            : err.message;
        errBox.classList.add("visible");
        loadingPanel.classList.remove("visible");
      } finally {
        clearInterval(timer);
        btn.disabled = false;
        btn.textContent = "Analyze Website";
      }
    });
  }

  window.SitePulseUtils = {
    HISTORY_KEY,
    CURRENT_KEY,
    getApiBase,
    escapeHtml,
    getHistory,
    saveToHistory,
    assessmentBadgeClass,
    formatDate,
  };

  document.addEventListener("DOMContentLoaded", () => {
    checkBackendStatus();
    renderRecentHistory();
    initHomepage();
  });
})();


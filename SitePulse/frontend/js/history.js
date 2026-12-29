/**
 * SitePulse – Analysis History Controller
 */

(function () {
  const {
    HISTORY_KEY,
    escapeHtml,
    getHistory,
    assessmentBadgeClass,
    formatDate,
  } = window.SitePulseUtils;

  function renderHistoryList(filterText = "") {
    const container = document.getElementById("history-container");
    if (!container) return;

    const query = filterText.trim().toLowerCase();
    const items = getHistory().filter((item) => {
      if (!query) return true;
      return (
        (item.url || "").toLowerCase().includes(query) ||
        (item.title || "").toLowerCase().includes(query) ||
        (item.assessment || "").toLowerCase().includes(query)
      );
    });

    if (items.length === 0) {
      container.innerHTML = `
        <div class="card" style="text-align:center; padding:2.5rem; color:var(--text-secondary);">
          <p style="margin-bottom:1rem;">No matching analysis history found.</p>
          <a href="index.html" class="btn-primary">Analyze a Website</a>
        </div>`;
      return;
    }

    container.innerHTML = items
      .map(
        (item) => `
        <div class="history-row">
          <div>
            <div class="history-url">${escapeHtml(item.url)}</div>
            <div class="history-meta">
              ${escapeHtml(item.title)} &bull; ${escapeHtml(formatDate(item.analyzed_at))}
            </div>
          </div>
          <div style="display:flex; align-items:center; gap:0.65rem; flex-wrap:wrap;">
            <span class="badge ${assessmentBadgeClass(item.assessment)}">
              ${escapeHtml(item.assessment)} (${escapeHtml(item.score)}/100)
            </span>
            <a href="analysis.html?id=${encodeURIComponent(item.id)}" class="btn-secondary">View Report</a>
            <button type="button" class="btn-secondary delete-item-btn" data-id="${escapeHtml(item.id)}" style="color:#ef4444;">
              Delete
            </button>
          </div>
        </div>`
      )
      .join("");

    container.querySelectorAll(".delete-item-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.getAttribute("data-id");
        const remaining = getHistory().filter((item) => item.id !== targetId);
        localStorage.setItem(HISTORY_KEY, JSON.stringify(remaining));
        renderHistoryList(document.getElementById("history-search")?.value || "");
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const searchInput = document.getElementById("history-search");
    const clearBtn = document.getElementById("clear-history-btn");

    renderHistoryList();

    if (searchInput) {
      searchInput.addEventListener("input", () => renderHistoryList(searchInput.value));
    }

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        localStorage.removeItem(HISTORY_KEY);
        renderHistoryList();
      });
    }
  });
})();


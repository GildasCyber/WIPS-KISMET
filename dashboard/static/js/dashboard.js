/**
 * WIPS Dashboard — Main JavaScript
 * Charts, Auto-refresh (AJAX polling), UI utilities
 */

"use strict";

// ══════════════════════════════════════════════
//  Chart.js global defaults — dark theme
// ══════════════════════════════════════════════
Chart.defaults.color = "#94a3b8";
Chart.defaults.borderColor = "#2a3f5f";
Chart.defaults.font.family = "'Inter', 'Segoe UI', system-ui, sans-serif";
Chart.defaults.font.size = 12;
Chart.defaults.plugins.legend.labels.boxWidth = 12;
Chart.defaults.plugins.legend.labels.padding = 16;
Chart.defaults.plugins.tooltip.backgroundColor = "#1e293b";
Chart.defaults.plugins.tooltip.borderColor = "#2a3f5f";
Chart.defaults.plugins.tooltip.borderWidth = 1;
Chart.defaults.plugins.tooltip.padding = 10;
Chart.defaults.plugins.tooltip.titleFont = { weight: "700" };

// Colour palettes
const SEV_COLORS = {
  CRITICAL: "#ef4444",
  HIGH:     "#f97316",
  MEDIUM:   "#eab308",
  LOW:      "#3b82f6",
};

const THREAT_COLORS = [
  "#ef4444","#f97316","#a855f7","#eab308","#64748b",
  "#06b6d4","#22c55e","#f43f5e","#8b5cf6","#14b8a6",
];

const LINE_GRADIENT_START = "rgba(6,182,212,.35)";
const LINE_GRADIENT_END   = "rgba(6,182,212,0)";

// Chart instances (kept for live update)
let chartAlertsHour  = null;
let chartThreatDist  = null;
let chartSevDist     = null;
let chartTopIncidents= null;

// ══════════════════════════════════════════════
//  buildGradient — area fill for line chart
// ══════════════════════════════════════════════
function buildGradient(ctx, area) {
  const gradient = ctx.createLinearGradient(0, area.top, 0, area.bottom);
  gradient.addColorStop(0, LINE_GRADIENT_START);
  gradient.addColorStop(1, LINE_GRADIENT_END);
  return gradient;
}

// ══════════════════════════════════════════════
//  initDashboardCharts
// ══════════════════════════════════════════════
function initDashboardCharts(alertsPerHour, threatDist, severityDist, topIncidents) {

  // ── Chart 1 · Alerts per hour (line) ──
  const ctxLine = document.getElementById("chartAlertsHour");
  if (ctxLine) {
    const labels = alertsPerHour.map(r => r.hour || r[0]);
    const data   = alertsPerHour.map(r => r.cnt  || r[1]);

    chartAlertsHour = new Chart(ctxLine, {
      type: "line",
      data: {
        labels,
        datasets: [{
          label: "Alertes",
          data,
          borderColor: "#06b6d4",
          borderWidth: 2,
          pointBackgroundColor: "#06b6d4",
          pointRadius: 3,
          pointHoverRadius: 6,
          tension: 0.4,
          fill: true,
          backgroundColor: function(context) {
            const chart = context.chart;
            const { ctx: c, chartArea } = chart;
            if (!chartArea) return LINE_GRADIENT_START;
            return buildGradient(c, chartArea);
          },
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: "#1e3050" }, ticks: { maxTicksLimit: 12 } },
          y: { grid: { color: "#1e3050" }, beginAtZero: true, ticks: { stepSize: 1 } },
        },
      },
    });
  }

  // ── Chart 2 · Threat distribution (pie) ──
  const ctxPie1 = document.getElementById("chartThreatDist");
  if (ctxPie1 && threatDist.length) {
    chartThreatDist = new Chart(ctxPie1, {
      type: "doughnut",
      data: {
        labels: threatDist.map(r => r.threat_type || r[0]),
        datasets: [{
          data: threatDist.map(r => r.cnt || r[1]),
          backgroundColor: THREAT_COLORS.slice(0, threatDist.length),
          borderColor: "#1e293b",
          borderWidth: 2,
          hoverOffset: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "58%",
        plugins: {
          legend: { position: "bottom", labels: { font: { size: 11 } } },
        },
      },
    });
  }

  // ── Chart 3 · Severity distribution (pie) ──
  const ctxPie2 = document.getElementById("chartSevDist");
  if (ctxPie2 && severityDist.length) {
    chartSevDist = new Chart(ctxPie2, {
      type: "doughnut",
      data: {
        labels: severityDist.map(r => r.severity || r[0]),
        datasets: [{
          data: severityDist.map(r => r.cnt || r[1]),
          backgroundColor: severityDist.map(r => SEV_COLORS[r.severity || r[0]] || "#64748b"),
          borderColor: "#1e293b",
          borderWidth: 2,
          hoverOffset: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "58%",
        plugins: {
          legend: { position: "bottom", labels: { font: { size: 11 } } },
        },
      },
    });
  }

  // ── Chart 4 · Top incidents (bar) ──
  const ctxBar = document.getElementById("chartTopIncidents");
  if (ctxBar && topIncidents.length) {
    chartTopIncidents = new Chart(ctxBar, {
      type: "bar",
      data: {
        labels: topIncidents.map(r => r.threat_type || r[0]),
        datasets: [{
          label: "Occurrences",
          data: topIncidents.map(r => r.total || r[1]),
          backgroundColor: topIncidents.map((_, i) => THREAT_COLORS[i % THREAT_COLORS.length] + "cc"),
          borderColor:     topIncidents.map((_, i) => THREAT_COLORS[i % THREAT_COLORS.length]),
          borderWidth: 1,
          borderRadius: 6,
          borderSkipped: false,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: { grid: { color: "#1e3050" } },
          y: { grid: { color: "#1e3050" }, beginAtZero: true, ticks: { stepSize: 1 } },
        },
      },
    });
  }
}

// ══════════════════════════════════════════════
//  Update charts from live API data
// ══════════════════════════════════════════════
function updateCharts(data) {
  // Line chart
  if (chartAlertsHour && data.alerts_per_hour) {
    const labels = data.alerts_per_hour.map(r => r.hour);
    const vals   = data.alerts_per_hour.map(r => r.cnt);
    chartAlertsHour.data.labels = labels;
    chartAlertsHour.data.datasets[0].data = vals;
    chartAlertsHour.update("none");
  }

  // Threat pie
  if (chartThreatDist && data.threat_dist) {
    chartThreatDist.data.labels = data.threat_dist.map(r => r.threat_type);
    chartThreatDist.data.datasets[0].data = data.threat_dist.map(r => r.cnt);
    chartThreatDist.data.datasets[0].backgroundColor = THREAT_COLORS.slice(0, data.threat_dist.length);
    chartThreatDist.update("none");
  }

  // Severity pie
  if (chartSevDist && data.severity_dist) {
    chartSevDist.data.labels = data.severity_dist.map(r => r.severity);
    chartSevDist.data.datasets[0].data = data.severity_dist.map(r => r.cnt);
    chartSevDist.data.datasets[0].backgroundColor = data.severity_dist.map(r => SEV_COLORS[r.severity] || "#64748b");
    chartSevDist.update("none");
  }
}

// ══════════════════════════════════════════════
//  KPI update helpers
// ══════════════════════════════════════════════
function updateKPI(id, newVal) {
  const el = document.getElementById("kpi-" + id);
  if (!el) return;
  const prev = parseInt(el.textContent, 10);
  if (prev !== newVal) {
    el.textContent = newVal;
    el.classList.remove("updated");
    void el.offsetWidth; // reflow
    el.classList.add("updated");
  }
}

// ══════════════════════════════════════════════
//  Auto-refresh (AJAX polling every 5s)
// ══════════════════════════════════════════════
let refreshInterval = null;
let countdown = 5;
const REFRESH_INTERVAL = 5000;

function startAutoRefresh() {
  const countdownEl = document.getElementById("refreshCountdown");
  const lastUpdateEl = document.getElementById("lastUpdate");

  function doRefresh() {
    fetch("/api/stats")
      .then(res => {
        if (!res.ok) throw new Error("API error");
        return res.json();
      })
      .then(data => {
        // Update KPIs
        updateKPI("total_alerts",     data.total_alerts);
        updateKPI("total_incidents",  data.total_incidents);
        updateKPI("critical_incidents", data.critical_incidents);
        updateKPI("open_incidents",   data.open_incidents);
        updateKPI("total_aps",        data.total_aps);
        updateKPI("total_mitigations",data.total_mitigations);
        updateKPI("successful_mitigations", data.successful_mitigations);

        // Update charts
        updateCharts(data);

        // Update timestamp
        if (lastUpdateEl) {
          lastUpdateEl.textContent = new Date().toLocaleTimeString("fr-FR");
        }
      })
      .catch(() => {
        // Silent fail — engine may be paused
      });
  }

  // Countdown display
  function tick() {
    countdown--;
    if (countdown <= 0) {
      countdown = 5;
      doRefresh();
    }
    if (countdownEl) countdownEl.textContent = countdown + "s";
  }

  refreshInterval = setInterval(tick, 1000);
  doRefresh(); // immediate first call
}

// ══════════════════════════════════════════════
//  Clock display
// ══════════════════════════════════════════════
function startClock() {
  const topbarTimeEl = document.getElementById("topbarTime");
  const liveTimeEl   = document.getElementById("liveTime");

  function update() {
    const now = new Date();
    const ts = now.toLocaleTimeString("fr-FR");
    if (topbarTimeEl) topbarTimeEl.textContent = ts;
    if (liveTimeEl)   liveTimeEl.textContent   = ts;
  }

  update();
  setInterval(update, 1000);
}

// ══════════════════════════════════════════════
//  Sidebar toggle (mobile)
// ══════════════════════════════════════════════
function toggleSidebar() {
  const sidebar = document.getElementById("sidebar");
  sidebar.classList.toggle("open");
}

// Close sidebar when clicking outside (mobile)
document.addEventListener("click", function(e) {
  const sidebar = document.getElementById("sidebar");
  const toggle  = document.querySelector(".sidebar-toggle");
  if (window.innerWidth <= 768 &&
      sidebar.classList.contains("open") &&
      !sidebar.contains(e.target) &&
      e.target !== toggle) {
    sidebar.classList.remove("open");
  }
});

// ══════════════════════════════════════════════
//  Page loader
// ══════════════════════════════════════════════
function hideLoader() {
  const loader = document.getElementById("pageLoader");
  if (loader) {
    loader.style.opacity = "0";
    setTimeout(() => loader.remove(), 300);
  }
}

// ══════════════════════════════════════════════
//  DOMContentLoaded — boot sequence
// ══════════════════════════════════════════════
document.addEventListener("DOMContentLoaded", function() {
  startClock();
  hideLoader();
});

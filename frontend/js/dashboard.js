// ===============================
// DASHBOARD JS – SPUDT (FIXED & CLEAN)
// ===============================

const API_BASE = "http://127.0.0.1:8000";

// ================= AUTH =================
const userId = localStorage.getItem("user_id");
const userName = localStorage.getItem("name");

if (!userId) {
  alert("Please login first");
  window.location.href = "login.html";
}

document.getElementById("userName").innerText = userName || "User";

// ================= LOGOUT =================
function logout() {
  localStorage.clear();
  window.location.href = "index.html";
}

// ================= INIT =================
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("userName").innerText = userName || "User";

  initDonutChart();
  initLineChart();

  loadStats();
  loadHistory();
  loadWeeklyChart();

  showSection("dashboard");
});

// ================= STATS =================
async function loadStats() {
  const res = await fetch(`${API_BASE}/api/dashboard/stats/${userId}`);
  const data = await res.json();

  console.log("STATS RESPONSE:", data);

  const total = data.total ?? 0;
  const malicious = data.malicious ?? 0;
  const safe = data.safe ?? 0;
  const accuracy = data.accuracy ?? 0;

  document.getElementById("totalScans").innerText = total;
  document.getElementById("maliciousCount").innerText = malicious;
  document.getElementById("safeCount").innerText = safe;
  document.getElementById("accuracy").innerText = accuracy + "%";

  // 🔥 ALERTS BY SEVERITY (FIX)
  updateDonutChart(malicious, 0, safe);
}

// ================= HISTORY + DONUT =================
async function loadHistory() {
  const res = await fetch(`${API_BASE}/api/dashboard/history/${userId}`);
  const data = await res.json();

  const table = document.getElementById("historyTable");
  table.innerHTML = "";

  let high = 0, medium = 0, low = 0;

  data.forEach(row => {
    const confidenceText =
      row.risk !== null && row.risk !== undefined
        ? row.risk + "%"
        : "N/A";

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${row.url}</td>
      <td>${row.category}</td>
      <td>${confidenceText}</td>
      <td>${new Date(row.date).toLocaleString()}</td>
    `;
    table.appendChild(tr);

    // 🔴 DONUT LOGIC
    if (row.category === "safe") {
      low++;
    } else {
      if (row.risk >= 75) high++;
      else if (row.risk >= 50) medium++;
      else low++;
    }
  });

  updateDonutChart(high, medium, low);
}

// ================= URL SCAN =================
async function scanFromDashboard() {
  const url = document.getElementById("dashboardUrl").value;
  if (!url) return alert("Please enter a URL");

  const res = await fetch(`${API_BASE}/scan-auth?user_id=${userId}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  });

  const data = await res.json();

  const box = document.getElementById("scanResult");
  const status = document.getElementById("resultStatus");
  const conf = document.getElementById("resultConfidence");

  box.classList.remove("hidden", "safe", "malicious");
  box.classList.add(data.result);

  status.innerText = data.result.toUpperCase();
  conf.innerText = data.confidence + "%";

  document.getElementById("dashboardUrl").value = "";

  loadStats();
  loadHistory();
  loadWeeklyChart();
}

// ================= CHARTS =================
let donutChart;
let lineChart;

// ---------- DONUT ----------
function initDonutChart() {
  const ctx = document.getElementById("donutChart").getContext("2d");

  donutChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: ["High Risk", "Medium Risk", "Low Risk"],
      datasets: [{
        data: [0, 0, 0],
        backgroundColor: ["#ff4d4d", "#facc15", "#4ade80"],
        borderWidth: 0
      }]
    },
    options: {
      cutout: "68%",
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: "#cfd2ff",
            usePointStyle: true
          }
        }
      }
    }
  });
}

// ---------- UPDATE DONUT ----------
function updateDonutChart(high, medium, low) {
  if (!donutChart) return;
  donutChart.data.datasets[0].data = [high, medium, low];
  donutChart.update();
}

// ---------- LINE ----------
function initLineChart() {
  const ctx = document.getElementById("lineChart").getContext("2d");

  lineChart = new Chart(ctx, {
    type: "line",
    data: {
      labels: [],
      datasets: [{
        data: [],
        borderColor: "#8b5cf6",
        backgroundColor: "rgba(139,92,246,0.25)",
        tension: 0.45,
        fill: true,
        pointRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      layout: {
        padding: { bottom: 20 }
      },
      scales: {
        x: {
          ticks: { color: "#cfd2ff", padding: 10 }
        },
        y: {
          ticks: { color: "#cfd2ff" }
        }
      },
      plugins: {
        legend: { display: false }
      }
    }
  });
}

// ================= WEEKLY =================
async function loadWeeklyChart() {
  const res = await fetch(`${API_BASE}/api/dashboard/weekly/${userId}`);
  const data = await res.json();

  lineChart.data.labels = data.labels;
  lineChart.data.datasets[0].data = data.counts;
  lineChart.update();
}

// ================= FILE SCAN =================
async function scanFile() {
  const fileInput = document.getElementById("fileInput");
  if (!fileInput.files.length) {
    alert("Select a file first");
    return;
  }

  const formData = new FormData();
  formData.append("file", fileInput.files[0]);

  const res = await fetch(
    `${API_BASE}/scan-file?user_id=${userId}`,
    { method: "POST", body: formData }
  );

  const data = await res.json();

  document.getElementById("fileResult").classList.remove("hidden");
  document.getElementById("fileStatus").innerText =
    `Result: ${data.result.toUpperCase()}`;
  document.getElementById("fileSeverity").innerText =
    `Severity: ${data.severity.toUpperCase()}`;

  loadHistory();
  loadStats();
}

// ================= NAV =================
function showSection(section) {
  const sections = [
    "dashboardSection",
    "scanUrlSection",
    "fileScanSection",
    "historySection",
    "aboutSection"
  ];

  sections.forEach(id => {
    document.getElementById(id).style.display = "none";
  });

  if (section === "dashboard")
    document.getElementById("dashboardSection").style.display = "block";
  if (section === "scanUrl")
    document.getElementById("scanUrlSection").style.display = "block";
  if (section === "fileScan")
    document.getElementById("fileScanSection").style.display = "block";
  if (section === "history")
    document.getElementById("historySection").style.display = "block";
  if (section === "about")
    document.getElementById("aboutSection").style.display = "block";
}

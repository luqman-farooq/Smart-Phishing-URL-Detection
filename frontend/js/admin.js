// ===============================
// ADMIN JS – SPUDT (FINAL WORKING)
// ===============================

// ================= AUTH CHECK =================
const role = localStorage.getItem("role");

if (role !== "admin") {
  alert("Unauthorized Access");
  window.location.href = "login.html";
}

// ================= CONFIG =================
const API_BASE = "http://127.0.0.1:8000";

// ================= LOGOUT =================
function logout() {
  localStorage.clear();
  window.location.href = "login.html";
}

// ================= INIT =================
document.addEventListener("DOMContentLoaded", () => {
  loadAdminStats();
  loadAdminUsers();
  loadAdminScans();
  loadAdminWeekly();
});

// ================= ADMIN STATS =================
async function loadAdminStats() {
  try {
    const res = await fetch(`${API_BASE}/api/admin/stats`);
    const data = await res.json();

    document.getElementById("adminUsers").innerText = data.users || 0;
    document.getElementById("adminScans").innerText = data.scans || 0;
    document.getElementById("adminMalicious").innerText = data.malicious || 0;

    const safe = (data.scans || 0) - (data.malicious || 0);
    document.getElementById("adminSafe").innerText = safe >= 0 ? safe : 0;

  } catch (err) {
    console.error("Admin stats error:", err);
  }
}

// ================= USERS TABLE =================
async function loadAdminUsers() {
  try {
    const res = await fetch(`${API_BASE}/api/admin/users`);
    const data = await res.json();

    const table = document.getElementById("usersTable");
    table.innerHTML = "";

    data.forEach(u => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${u.email}</td>
        <td>${u.total}</td>
        <td>${u.malicious}</td>
        <td>${u.status}</td>
      `;
      table.appendChild(tr);
    });

  } catch (err) {
    console.error("Admin users error:", err);
  }
}

// ================= ALL SCANS =================
async function loadAdminScans() {
  try {
    const res = await fetch(`${API_BASE}/api/admin/scans`);
    const data = await res.json();

    const table = document.getElementById("scansTable");
    table.innerHTML = "";

    let high = 0, medium = 0, low = 0;

    data.forEach(row => {
      const tr = document.createElement("tr");

      tr.innerHTML = `
        <td>${row.user}</td>
        <td class="url">${row.target}</td>
        <td class="${row.result}">${row.result.toUpperCase()}</td>
        <td>${row.severity.toUpperCase()}</td>
        <td>${row.confidence}%</td>
        <td>${new Date(row.date).toLocaleString()}</td>
      `;

      table.appendChild(tr);

      if (row.severity === "high") high++;
      else if (row.severity === "medium") medium++;
      else low++;
    });

    updateAdminDonut(high, medium, low);

  } catch (err) {
    console.error("Admin scans error:", err);
  }
}

// ================= WEEKLY CHART =================
async function loadAdminWeekly() {
  try {
    const res = await fetch(`${API_BASE}/api/admin/weekly`);
    const data = await res.json();

    const ctx = document.getElementById("adminLineChart");

    new Chart(ctx, {
      type: "line",
      data: {
        labels: data.labels,
        datasets: [{
          data: data.counts,
          borderColor: "#8b5cf6",
          backgroundColor: "rgba(139,92,246,0.3)",
          fill: true,
          tension: 0.4
        }]
      },
      options: {
        responsive: true,
        plugins: { legend: { display: false } }
      }
    });

  } catch (err) {
    console.error("Admin weekly error:", err);
  }
}

// ================= DONUT CHART =================
let adminDonut;

function updateAdminDonut(high, medium, low) {
  const ctx = document.getElementById("adminDonutChart");

  if (adminDonut) adminDonut.destroy();

  adminDonut = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: ["High Risk", "Medium Risk", "Low Risk"],
      datasets: [{
        data: [high, medium, low],
        backgroundColor: ["#ff4d4d", "#8b5cf6", "#3ddc97"],
        borderWidth: 0
      }]
    },
    options: {
      cutout: "70%",
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#cfd2ff" }
        }
      }
    }
  });
}

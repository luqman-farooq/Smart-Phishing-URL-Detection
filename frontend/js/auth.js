const API = "http://127.0.0.1:8000";

// ==========================
// SIGNUP
// ==========================
async function signup() {
  const name = document.getElementById("name").value;
  const email = document.getElementById("email").value.trim().toLowerCase();
  const password = document.getElementById("password").value;


  if (!name || !email || !password) {
    alert("All fields are required");
    return;
  }

  const res = await fetch(`${API}/signup`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, email, password }) // ✅ NAME ADDED
  });

  const data = await res.json();

  if (res.ok) {
    alert("Signup successful. Please login.");
    window.location.href = "login.html";
  } else {
    alert(data.detail || "Signup failed");
  }
}

// ==========================
// LOGIN
async function loginUser() {
  const email = document.getElementById("email").value.trim().toLowerCase();
  const password = document.getElementById("password").value;

  if (!email || !password) {
    alert("Email and password required");
    return;
  }
  console.log("LOGIN DATA:", email, password);
    const res = await fetch("http://127.0.0.1:8000/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password })
    });

    const data = await res.json();

    if (!res.ok) {
      alert(data.detail || "Login failed");
      return;
    }

    // 🔥 SAVE SESSION
localStorage.setItem("user_id", data.user_id);

localStorage.setItem("role", data.role);

if (data.role === "admin") {
  window.location.href ="admin.html";
} else {
  window.location.href = "dashboard.html";
}
}



// ================= FORGOT PASSWORD =================
function sendResetLink() {
  const email = document.getElementById("resetEmail").value;
  if (!email) {
    alert("Enter email");
    return;
  }

  alert("Reset link sent (simulation)");
  window.location.href = "reset-password.html";
}

function updatePassword() {
  const p1 = document.getElementById("newPassword").value;
  const p2 = document.getElementById("confirmPassword").value;

  if (!p1 || !p2) {
    alert("Fill all fields");
    return;
  }

  if (p1 !== p2) {
    alert("Passwords do not match");
    return;
  }

  alert("Password updated successfully (simulation)");
  window.location.href = "login.html";
}

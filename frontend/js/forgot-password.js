function sendResetLink() {
  const email = document.getElementById("resetEmail").value;

  if (!email) {
    alert("Please enter your email");
    return;
  }

  // 🔹 DEMO ONLY (Faculty ke liye enough)
  alert(
    "If this email exists, a password reset link has been sent.\n\n(" +
    email +
    ")"
  );

  // redirect back
  window.location.href = "login.html";
}

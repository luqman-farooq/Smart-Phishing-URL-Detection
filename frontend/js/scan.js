console.log("scan.js loaded");


async function scanURL() {
  console.log("Scan started");

  const url = document.getElementById("urlInput").value;

  if (!url) {
    alert("Please enter a URL");
    return;
  }

  try {
    const response = await fetch("http://127.0.0.1:8000/scan-url", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url: url })
    });

    const data = await response.json();
    console.log("Backend response:", data);

    let title = "✅ Safe URL";

if (data.result === "malicious") {
  title = "⚠️ Malicious URL";
} else if (data.result === "suspicious") {
  title = "⚠️ Suspicious URL";
}

document.getElementById("resultTitle").innerText = title;


    document.getElementById("resultText").innerText =
      `Confidence: ${data.confidence}%`;

    document.getElementById("resultPopup").classList.remove("hidden");

  } catch (error) {
    console.error("Fetch error:", error);
    alert("Backend not reachable");
  }
}

function closePopup() {
  document.getElementById("resultPopup").classList.add("hidden");
}

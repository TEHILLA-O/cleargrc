const root = document.documentElement;
const toggle = document.getElementById("theme-toggle");
const stored = localStorage.getItem("cleargrc-theme");
if (stored) {
  root.setAttribute("data-theme", stored);
  if (toggle) toggle.textContent = stored === "dark" ? "Light theme" : "Dark theme";
}

toggle?.addEventListener("click", () => {
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  localStorage.setItem("cleargrc-theme", next);
  toggle.textContent = next === "dark" ? "Light theme" : "Dark theme";
});

const scanForm = document.getElementById("scan-form");
scanForm?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = scanForm.querySelector("button");
  if (button) {
    button.disabled = true;
    button.textContent = "Scanning…";
  }
  try {
    await fetch("/api/v1/checks/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    window.location.reload();
  } catch (error) {
    if (button) {
      button.disabled = false;
      button.textContent = "Run scan";
    }
    alert("Scan failed. Check the server logs.");
  }
});

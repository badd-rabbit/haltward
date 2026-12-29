// The page works without this. It puts the visitor's own system first, copies commands and draws squircles.
const agent = navigator.userAgent;
const system = /iPhone|iPad|Android|CrOS/.test(agent) || (/Mac/.test(agent) && navigator.maxTouchPoints > 1) ? null
  : /Windows/.test(agent) ? "windows" : /Mac/.test(agent) ? "mac" : /Linux/.test(agent) ? "linux" : null;
const mine = system && document.querySelector(`[data-system="${system}"]`);
if (mine) {
  mine.parentElement.prepend(mine);
  const get = document.getElementById("get");
  get.textContent = `Install on ${mine.querySelector("h3").textContent}`;
}

const timers = new WeakMap();
async function copy(button, target) {
  let message = "Copied";
  try {
    await navigator.clipboard.writeText(target.innerText.trim());
  } catch {
    message = "Copy failed";
  }
  const tip = button.nextElementSibling;
  clearTimeout(timers.get(button));
  tip.textContent = "";
  requestAnimationFrame(() => (tip.textContent = message));
  timers.set(button, setTimeout(() => (tip.textContent = ""), 2000));
}
if ("CommandEvent" in window) {
  document.addEventListener("command", (event) => event.command === "--copy" && copy(event.source, event.target), true);
} else {
  document.addEventListener("click", (event) => {
    const button = event.target.closest('button[command="--copy"]');
    if (button) copy(button, document.getElementById(button.getAttribute("commandfor")));
  });
}

// The same curve as the app, and as `corner-shape: squircle`.
function squircle(w, h, radius) {
  const r = Math.min(radius, w / 2, h / 2);
  const points = [];
  for (const [x, y, sx, sy, back] of [[w - r, r, 1, -1, 1], [w - r, h - r, 1, 1, 0], [r, h - r, -1, 1, 1], [r, r, -1, -1, 0]])
    for (let i = 0; i <= 12; i++) {
      const angle = ((back ? 12 - i : i) / 12) * (Math.PI / 2);
      points.push(`${x + sx * r * Math.sqrt(Math.max(0, Math.cos(angle)))} ${y + sy * r * Math.sqrt(Math.max(0, Math.sin(angle)))}`);
    }
  return `path("M${points.join("L")}Z")`;
}
if (!CSS.supports("corner-shape", "squircle")) {
  const shape = new ResizeObserver((entries) => {
    for (const { target } of entries) {
      // Holds a message that sticks out, so cutting its corners would cut that off too.
      if (target.classList.contains("command")) continue;
      target.style.clipPath = squircle(target.offsetWidth, target.offsetHeight, parseFloat(getComputedStyle(target).borderTopLeftRadius));
    }
  });
  document.querySelectorAll(".sq").forEach((element) => shape.observe(element));
}

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./ui/ui.css";
import "./screens/screens.css";

async function start() {
  const root = createRoot(document.getElementById("root")!);
  // In a browser there is no guard to talk to, so development uses pretend data. Real builds leave this out.
  if (import.meta.env.DEV && !("__TAURI_INTERNALS__" in window)) {
    const options = new URLSearchParams(location.search);
    if (options.has("gallery")) {
      document.documentElement.dataset.look = options.get("look") ?? "light";
      const { Gallery } = await import("./Gallery");
      return root.render(<Gallery />);
    }
    const { demoBridge } = await import("./demo-bridge");
    return root.render(<App bridge={demoBridge(options.get("scene") ?? "on")} />);
  }
  const { tauriBridge } = await import("./tauri-bridge");
  root.render(
    <StrictMode>
      <App bridge={tauriBridge} />
    </StrictMode>,
  );
}
void start();

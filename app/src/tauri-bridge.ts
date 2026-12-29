import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { Bridge, Happening, Held, ScanProgress, Status } from "./bridge";

type Answer =
  | { answer: "status"; value: Status }
  | { answer: "history"; value: Happening[] }
  | { answer: "quarantine"; value: Held[] }
  | { answer: "done"; value: string };

async function ask<T>(request: object): Promise<T> {
  return (await invoke<Answer>("ask", { request })).value as T;
}

function on(name: string, tell: (value: string) => void) {
  const stop = listen<string>(name, (event) => tell(event.payload));
  return () => void stop.then((end) => end());
}

export const tauriBridge: Bridge = {
  status: () => ask({ ask: "status" }),
  history: () => ask({ ask: "history", limit: 200 }),
  quarantine: () => ask({ ask: "quarantine" }),
  remove: (id) => ask({ ask: "delete", id }),
  updateThreats: () => ask({ ask: "update_threats" }),
  update: () => ask({ ask: "update" }),
  admin: (action) => invoke("admin", { action }),
  scan: (place, tell) => {
    const progress = new Channel<ScanProgress>();
    progress.onmessage = tell;
    return invoke("scan", { place, progress });
  },
  stopScan: () => invoke("stop_scan"),
  choices: () => invoke("choices"),
  saveChoices: (choices) => invoke("save_choices", { choices }),
  terminal: () => invoke("terminal"),
  setTerminal: (on) => invoke("set_terminal", { on }),
  openPrivacySettings: () => invoke("open_privacy_settings"),
  openUninstaller: () => invoke("open_uninstaller"),
  onHappening: (tell) => on("happening", tell),
  onGo: (tell) => on("go", tell),
};

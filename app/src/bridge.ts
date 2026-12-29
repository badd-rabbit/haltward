/** Everything the window can ask for. The Rust side is in `src-tauri/src`. */
export type GuardState = "on" | "off" | "needs_permission" | "paused" | "failed";
export type Guard = { name: string; state: GuardState; detail: string };
/** How often something turned up on this computer. */
export type Found = { commands: number; websites: number; files: number; to_check: number };
export type Status = { version: string; since: number; guards: Guard[]; found: Found };
export type Outcome = "stopped" | "quarantined" | "noticed" | "failed";
export type Happening = { time: number; outcome: Outcome; title: string; body: string; subject: string; rules: string[] };
export type Held = { id: string; time: number; original: string; summary: string };
export type SwitchName = "commands" | "files" | "links" | "updates";

/** Choices that need the administrator password. */
export type AdminAction =
  | { do: "install" }
  | { do: "switch"; guard: SwitchName; on: boolean }
  | { do: "restore"; id: string }
  | { do: "allow_site"; site: string };

export type Finding = { path: string; verdict: "unsure" | "dangerous"; summary: string };
export type ScanProgress = { checked: number; total: number };
export type ScanResult = { checked: number; skipped: number; finished: boolean; findings: Finding[] };
export type Look = "system" | "light" | "dark";
export type Choices = { look: Look; menu_bar: boolean; welcomed: boolean };
export type Place = "downloads" | "file" | "folder";

/** `cancelled`: the person closed the password question. `absent`: the guard is not running. */
export type Fault = { kind: "absent" | "cancelled" | "failed"; message: string };
export const isFault = (error: unknown): error is Fault =>
  typeof error === "object" && error !== null && "kind" in error && "message" in error;
export const explain = (error: unknown) => (isFault(error) ? error.message : String(error));

export type Bridge = {
  status(): Promise<Status>;
  history(): Promise<Happening[]>;
  quarantine(): Promise<Held[]>;
  remove(id: string): Promise<string>;
  updateThreats(): Promise<string>;
  /** Looks for a newer Haltward and installs it. */
  update(): Promise<string>;
  admin(action: AdminAction): Promise<string>;
  /** Null when nothing was picked. */
  scan(place: Place, onProgress: (progress: ScanProgress) => void): Promise<ScanResult | null>;
  stopScan(): Promise<void>;
  choices(): Promise<Choices>;
  saveChoices(choices: Choices): Promise<void>;
  /** Whether commands are checked when Enter is pressed. Null when that cannot be told. */
  terminal(): Promise<boolean | null>;
  setTerminal(on: boolean): Promise<string>;
  openPrivacySettings(): Promise<void>;
  openUninstaller(): Promise<void>;
  onHappening(tell: () => void): () => void;
  /** The menu bar asked for a page, or for a scan. */
  onGo(tell: (where: string) => void): () => void;
};

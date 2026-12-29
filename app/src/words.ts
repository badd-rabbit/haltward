import type { Found, Guard, Happening, ScanResult, Status } from "./bridge";

const HIDDEN = /[\p{Cc}\u200b-\u200f\u202a-\u202e\u2066-\u2069]/gu;

/** Shows characters that could make a file name look like something else. */
export const clean = (text: string) => text.replace(HIDDEN, "·");

export const fileName = (path: string) => clean(path.split(systemOf(navigator.userAgent) === "windows" ? /[\\/]/ : "/").filter(Boolean).at(-1) ?? path);

export function ago(time: number, now = Date.now() / 1000): string {
  const seconds = Math.max(0, now - time);
  if (seconds < 60) return "just now";
  const [count, unit] =
    seconds < 3600 ? [seconds / 60, "minute"] : seconds < 86400 ? [seconds / 3600, "hour"] : [seconds / 86400, "day"];
  const whole = Math.floor(count as number);
  return `${whole} ${unit}${whole === 1 ? "" : "s"} ago`;
}

const count = (n: number, one: string) => `${n.toLocaleString("en")} ${one}${n === 1 ? "" : "s"}`;

export type Mood = { gate: "shut" | "ajar" | "open"; title: string; text: string; fix?: "permission" | "guards" };

/** Every line, also when nothing was found: a zero is good news worth reading. */
export const foundLines = (found: Found): [string, number][] => [
  ["Dangerous commands stopped", found.commands],
  ["Dangerous websites blocked", found.websites],
  ["Dangerous files locked away", found.files],
  ["Things for you to check", found.to_check],
];

export type System = "mac" | "windows" | "linux";

export const systemOf = (browser: string): System =>
  /Windows/.test(browser) ? "windows" : /Linux|X11/.test(browser) ? "linux" : "mac";

/** What the system asks for before protection changes. */
export const askedFor = () => (systemOf(navigator.userAgent) === "windows" ? "permission" : "password");

/** Where the small gate is, in the words of each system. */
export const GATE_PLACE: Record<System, string> = { mac: "menu bar", windows: "taskbar", linux: "top bar" };

/** One honest sentence for the whole computer. */
export function mood(status: Status, history: Happening[]): Mood {
  const guards = status.guards;
  const needs = guards.find((guard) => guard.state === "needs_permission");
  if (needs) return { gate: "ajar", title: "Haltward needs your OK", text: needs.detail, fix: "permission" };
  const broken = guards.find((guard) => guard.state === "failed");
  if (broken) return { gate: "ajar", title: `${broken.name}: not working`, text: broken.detail };
  const off = guards.filter((guard) => guard.state === "off" && guard.name !== "Updates");
  if (off.length) {
    const names = off.map((guard) => guard.name.toLowerCase());
    const list = new Intl.ListFormat("en").format(names);
    return {
      gate: off.length === 3 ? "open" : "ajar",
      title: `${list[0]!.toUpperCase()}${list.slice(1)} are not checked`,
      text: "Someone turned this off. You can turn it on again under Guards.",
      fix: "guards",
    };
  }
  const last = history.find((event) => event.outcome !== "noticed");
  const text = last ? `Last stepped in ${ago(last.time)}. ${last.title}.` : "Nothing dangerous has turned up so far.";
  return { gate: "shut", title: "Your computer is guarded", text };
}

export const stateWord: Record<Guard["state"], string> = {
  on: "On",
  off: "Off",
  needs_permission: "Needs your OK",
  paused: "Paused",
  failed: "Not working",
};

export function scanWords(result: ScanResult): { title: string; text: string } {
  const { checked, skipped, finished, findings } = result;
  const dangerous = findings.filter((finding) => finding.verdict === "dangerous").length;
  const title = dangerous
    ? `${count(dangerous, "dangerous file")} found`
    : findings.length
      ? `${count(findings.length, "file")} to look at`
      : !finished
        ? "Scan stopped early"
        : checked === 0 && skipped
          ? "Nothing could be checked"
          : "No known threats found";
  const parts = [`Checked ${count(checked, "file")}.`];
  if (skipped) parts.push(`${count(skipped, "file")} could not be checked, for example because ${skipped === 1 ? "it is" : "they are"} only in ${systemOf(navigator.userAgent) === "windows" ? "OneDrive" : "iCloud"}.`);
  if (!finished) parts.push("The rest was not checked.");
  if (findings.length) parts.push("Nothing was moved or deleted. Do not open what is listed here.");
  return { title, text: parts.join(" ") };
}

import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from "vitest";
import { App } from "./App";
import type { Bridge, Status } from "./bridge";
import { ago, clean, fileName, mood, scanWords, systemOf } from "./words";

const absent = { kind: "absent", message: "Haltward is not running." };
const cancelled = { kind: "cancelled", message: "Nothing was changed." };

function fake(change: Partial<Bridge> = {}) {
  const status: Status = {
    version: "0.1.0",
    since: 0,
    guards: ["Commands", "Files", "Links"].map((name) => ({ name, state: "on" as const, detail: `${name} detail.` })),
    found: { commands: 0, websites: 12, files: 0, to_check: 1 },
  };
  const nasty = `/Users/sam/Downloads/<img src=x onerror="window.owned=1">\u202Efdp.${"long".repeat(80)}.app`;
  const bridge = {
    status: vi.fn(async () => structuredClone(status)),
    history: vi.fn(async () => [
      { time: 1, outcome: "stopped" as const, title: "We blocked a dangerous website", body: "It steals.", subject: "bad.example", rules: ["bad-website"] },
      { time: 1, outcome: "noticed" as const, title: "Check a file before opening it", body: "Odd.", subject: nasty, rules: ["double-ending"] },
    ]),
    quarantine: vi.fn(async () => [{ id: "7", time: 1, original: nasty, summary: "It is malware." }]),
    remove: vi.fn(async () => "Deleted."),
    updateThreats: vi.fn(async () => "You already have the newest threat list."),
    update: vi.fn(async () => "You already have the newest version."),
    admin: vi.fn(async () => "Done."),
    scan: vi.fn(async () => null),
    stopScan: vi.fn(async () => {}),
    choices: vi.fn(async () => ({ look: "light" as const, menu_bar: true, welcomed: true })),
    saveChoices: vi.fn(async () => {}),
    terminal: vi.fn(async (): Promise<boolean | null> => null),
    setTerminal: vi.fn(async () => "Changed."),
    openPrivacySettings: vi.fn(async () => {}),
    openUninstaller: vi.fn(async () => {}),
    onHappening: vi.fn(() => () => {}),
    onGo: vi.fn(() => () => {}),
    ...change,
  };
  return { bridge: bridge as { [Name in keyof Bridge]: Mock<Bridge[Name]> }, status };
}
const show = async (bridge: Bridge, page?: string) => {
  render(<App bridge={bridge} />);
  if (page) fireEvent.click(await screen.findByRole("button", { name: new RegExp(`^${page}`) }));
};
const confirmHold = (name: string) => {
  const button = screen.getByRole("button", { name: new RegExp(name) });
  fireEvent.click(button, { detail: 0 });
  fireEvent.click(button, { detail: 0 });
};

let errors: ReturnType<typeof vi.spyOn>;
beforeEach(() => void (errors = vi.spyOn(console, "error")));
afterEach(() => {
  expect(errors).not.toHaveBeenCalled();
  errors.mockRestore();
});

describe("the window", () => {
  it("shows every page without an error", async () => {
    await show(fake().bridge);
    for (const page of ["Activity", "Quarantine", "Guards", "Settings", "Home"]) {
      fireEvent.click(await screen.findByRole("button", { name: new RegExp(`^${page}`) }));
      if (page !== "Home") expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe(page);
    }
    expect(await screen.findByText("Your computer is guarded")).toBeTruthy();
  });

  it("lists what was found on this computer, zeros included", async () => {
    await show(fake().bridge);
    const list = await screen.findByRole("region", { name: "Found on this computer so far" });
    const lines = [...list.querySelectorAll("dl > div")].map((line) => [line.children[0]?.textContent, line.children[1]?.textContent]);
    expect(lines).toEqual([
      ["Dangerous commands stopped", "0"],
      ["Dangerous websites blocked", "12"],
      ["Dangerous files locked away", "0"],
      ["Things for you to check", "1"],
    ]);
  });

  it("updates itself at the press of a button", async () => {
    const { bridge } = fake();
    await show(bridge, "Settings");
    fireEvent.click(await screen.findByRole("button", { name: "Look for an update" }));
    expect(await screen.findByText("You already have the newest version.")).toBeTruthy();
    expect(bridge.update).toHaveBeenCalledTimes(1);
  });

  it("is still guarded when it does not update itself", async () => {
    const { bridge, status } = fake();
    status.guards.push({ name: "Updates", state: "off", detail: "This is version 0.1.0." });
    bridge.status.mockResolvedValue(status);
    await show(bridge);
    expect(await screen.findByText("Your computer is guarded")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Guards/ }));
    fireEvent.click(await screen.findByRole("switch", { name: "Updates" }));
    await waitFor(() => expect(bridge.admin).toHaveBeenCalledWith({ do: "switch", guard: "updates", on: true }));
  });

  it("notices that the guard stopped, and that it is back", async () => {
    const { bridge, status } = fake();
    let tell = () => {};
    bridge.onHappening.mockImplementation((happened) => ((tell = happened), () => {}));
    await show(bridge);
    await screen.findByText("Your computer is guarded");
    bridge.status.mockRejectedValue(absent);
    await act(async () => tell());
    expect(await screen.findByText("Haltward is not running")).toBeTruthy();
    bridge.status.mockResolvedValue(status);
    await act(async () => tell());
    expect(await screen.findByText("Your computer is guarded")).toBeTruthy();
  });

  it("shows hostile names as plain text", async () => {
    await show(fake().bridge, "Quarantine");
    const name = await screen.findByText(/onerror/);
    expect(name.textContent).toContain("·fdp.");
    expect(document.querySelector("img")).toBeNull();
    expect("owned" in window).toBe(false);
  });
});

describe("guards", () => {
  it("turning one on asks straight away, turning one off needs a hold", async () => {
    const { bridge, status } = fake();
    status.guards[2]!.state = "off";
    await show(bridge, "Guards");
    fireEvent.click(await screen.findByRole("switch", { name: "Links" }));
    await waitFor(() => expect(bridge.admin).toHaveBeenCalledWith({ do: "switch", guard: "links", on: true }));
    await waitFor(() => expect(screen.getByRole("switch", { name: "Files" }).getAttribute("aria-disabled")).toBe("false"));
    fireEvent.click(screen.getByRole("switch", { name: "Files" }));
    expect(bridge.admin).toHaveBeenCalledOnce();
    confirmHold("turn off");
    await waitFor(() => expect(bridge.admin).toHaveBeenLastCalledWith({ do: "switch", guard: "files", on: false }));
  });

  it("a cancelled password leaves the switch as it was, without an error", async () => {
    const { bridge } = fake({ admin: vi.fn(() => Promise.reject(cancelled)) });
    await show(bridge, "Guards");
    fireEvent.click(await screen.findByRole("switch", { name: "Files" }));
    confirmHold("turn off");
    await waitFor(() => expect(screen.getByRole("switch", { name: "Files" }).getAttribute("aria-disabled")).toBe("false"));
    expect(screen.getByRole("switch", { name: "Files" }).getAttribute("aria-checked")).toBe("true");
    expect(screen.queryByText("Nothing was changed.")).toBeNull();
  });
});

describe("the terminal", () => {
  it("is turned on with a click, and off with a hold, without the password", async () => {
    const { bridge } = fake({ terminal: vi.fn(async () => false) });
    await show(bridge, "Guards");
    fireEvent.click(await screen.findByRole("switch", { name: "Terminal" }));
    await waitFor(() => expect(bridge.setTerminal).toHaveBeenCalledWith(true));
    const button = screen.getByRole("switch", { name: "Terminal" });
    await waitFor(() => expect(button.getAttribute("aria-checked")).toBe("true"));
    await waitFor(() => expect(button.getAttribute("aria-disabled")).toBe("false"));
    fireEvent.click(button);
    expect(bridge.setTerminal).toHaveBeenCalledOnce();
    confirmHold("turn off");
    await waitFor(() => expect(bridge.setTerminal).toHaveBeenLastCalledWith(false));
    expect(bridge.admin).not.toHaveBeenCalled();
  });
  it("stays off, with the reason, when it could not be changed", async () => {
    const failed = vi.fn(() => Promise.reject({ kind: "failed", message: "The profile is locked." }));
    await show(fake({ terminal: vi.fn(async () => false), setTerminal: failed }).bridge, "Guards");
    fireEvent.click(await screen.findByRole("switch", { name: "Terminal" }));
    expect(await screen.findByText("The profile is locked.")).toBeTruthy();
    expect(screen.getByRole("switch", { name: "Terminal" }).getAttribute("aria-checked")).toBe("false");
  });
  it("is not shown when it cannot be told", async () => {
    await show(fake().bridge, "Guards");
    await screen.findByRole("switch", { name: "Links" });
    expect(screen.queryByRole("switch", { name: "Terminal" })).toBeNull();
  });
});

describe("quarantine", () => {
  it("deletes only after a confirmed hold", async () => {
    const { bridge } = fake();
    await show(bridge, "Quarantine");
    fireEvent.click(await screen.findByRole("button", { expanded: false }));
    expect(bridge.remove).not.toHaveBeenCalled();
    confirmHold("delete");
    await waitFor(() => expect(bridge.remove).toHaveBeenCalledWith("7"));
    expect(await screen.findByText("Deleted.")).toBeTruthy();
  });
});

describe("scans", () => {
  it("one that was stopped is never called clear", async () => {
    const { bridge } = fake({ scan: vi.fn(async () => ({ checked: 5, skipped: 0, finished: false, findings: [] })) });
    await show(bridge);
    fireEvent.click(await screen.findByRole("button", { name: /Scan Downloads/ }));
    expect(await screen.findByText("Scan stopped early")).toBeTruthy();
    expect(screen.queryByText(/No known threats/)).toBeNull();
  });
  it("one that cannot start says why", async () => {
    const { bridge } = fake({ scan: vi.fn(() => Promise.reject({ kind: "failed", message: "Haltward is not installed." })) });
    await show(bridge);
    fireEvent.click(await screen.findByRole("button", { name: /Scan Downloads/ }));
    expect(await screen.findByText("Haltward is not installed.")).toBeTruthy();
  });
});

describe("first run", () => {
  it("explains, survives a cancelled password, then turns on", async () => {
    let isInstalled = false;
    const { bridge, status } = fake({ choices: vi.fn(async () => ({ look: "light" as const, menu_bar: true, welcomed: false })) });
    bridge.status.mockImplementation(async () => {
      if (!isInstalled) throw absent;
      return status;
    });
    bridge.admin.mockRejectedValueOnce(cancelled).mockImplementation(async () => ((isInstalled = true), "Done."));
    await show(bridge);
    const turnOn = async () => fireEvent.click(await screen.findByRole("button", { name: /Turn protection on/ }));
    await turnOn();
    expect((await screen.findByRole("alert")).textContent).toContain("still off");
    await turnOn();
    fireEvent.click(await screen.findByRole("button", { name: "Open Haltward" }));
    expect(bridge.saveChoices).toHaveBeenCalledWith({ look: "light", menu_bar: true, welcomed: true });
    expect(within(await screen.findByRole("main")).getByText("Your computer is guarded")).toBeTruthy();
  });
});

describe("first run, the terminal", () => {
  const first = () => fake({ terminal: vi.fn(async () => false), choices: vi.fn(async () => ({ look: "light" as const, menu_bar: true, welcomed: false })) });
  it("is offered, and refusing leaves it off", async () => {
    const { bridge } = first();
    await show(bridge);
    await waitFor(() => expect(document.activeElement?.textContent).toBe("Do you use the terminal?"));
    fireEvent.click(screen.getByRole("button", { name: "No thanks" }));
    expect(await screen.findByRole("button", { name: "Open Haltward" })).toBeTruthy();
    await waitFor(() => expect(document.activeElement?.textContent).toBe("Your computer is guarded"));
    expect(bridge.setTerminal).not.toHaveBeenCalled();
  });
  it("can be accepted", async () => {
    const { bridge } = first();
    await show(bridge);
    fireEvent.click(await screen.findByRole("button", { name: "Check my commands" }));
    expect(await screen.findByRole("button", { name: "Open Haltward" })).toBeTruthy();
    expect(bridge.setTerminal).toHaveBeenCalledWith(true);
  });
});

describe("on Linux", () => {
  const browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/60.5 Safari/605.1.15";
  beforeEach(() => void vi.spyOn(navigator, "userAgent", "get").mockReturnValue(browser));
  afterEach(() => vi.restoreAllMocks());

  it("never sends people to settings that only a Mac has", async () => {
    const { bridge, status } = fake();
    status.guards[1] = { name: "Files", state: "needs_permission", detail: "Haltward cannot watch everything." };
    bridge.status.mockResolvedValue(status);
    await show(bridge);
    expect(await screen.findByText("Haltward cannot watch everything.")).toBeTruthy();
    expect(screen.queryByText("Open System Settings")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /^Settings/ }));
    expect(await screen.findByText("Show in the top bar")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(bridge.openUninstaller).toHaveBeenCalledOnce();
  });

  it("is told apart from the others", () => {
    expect(systemOf(browser)).toBe("linux");
    expect(systemOf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edg/140.0")).toBe("windows");
    expect(systemOf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15")).toBe("mac");
  });
});

describe("on Windows", () => {
  const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0";
  beforeEach(() => void vi.spyOn(navigator, "userAgent", "get").mockReturnValue(browser));
  afterEach(() => vi.restoreAllMocks());

  it("asks for permission, because Windows wants no password", async () => {
    const { bridge } = fake();
    await show(bridge);
    fireEvent.click(await screen.findByRole("button", { name: /^Guards/ }));
    expect(await screen.findByText(/needs your permission/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Settings/ }));
    expect(await screen.findByText("Show in the taskbar")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open uninstaller" })).toBeTruthy();
  });

  it("knows how Windows writes places", () => {
    expect(fileName("C:\\Users\\Ann B\\Downloads\\invoice.exe")).toBe("invoice.exe");
  });
});

describe("words", () => {
  it("shows hidden characters", () => {
    expect(clean("a\u202Eb\nc\u200B")).toBe("a·b·c·");
    expect(fileName("/a/b/")).toBe("b");
    expect(fileName("/")).toBe("/");
  });
  it("tells the time, also when the clock was changed", () => {
    expect([ago(100, 90), ago(0, 60), ago(0, 7300), ago(0, 86400 * 3)]).toEqual(["just now", "1 minute ago", "2 hours ago", "3 days ago"]);
  });
  it("never says guarded while something is off or broken", () => {
    const { status } = fake();
    for (const state of ["off", "failed", "needs_permission"] as const) {
      const guards = [{ ...status.guards[0]!, state }, ...status.guards.slice(1)];
      expect(mood({ ...status, guards }, []).gate).not.toBe("shut");
    }
  });
  it("is honest about scans", () => {
    const of = (change: object) => scanWords({ checked: 2, skipped: 0, finished: true, findings: [], ...change });
    expect(of({}).title).toBe("No known threats found");
    expect(of({ checked: 0, skipped: 3 }).title).toBe("Nothing could be checked");
    expect(of({ skipped: 1 }).text).toContain("1 file could not be checked, for example because it is only in iCloud");
    expect(of({ findings: [{ path: "/a", verdict: "dangerous", summary: "" }], finished: false }).title).toBe("1 dangerous file found");
  });
});

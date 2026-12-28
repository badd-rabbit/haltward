import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { Handoff } from "./Handoff";
import { HoldButton } from "./HoldButton";
import { LiquidButton } from "./LiquidButton";
import { Menu } from "./Menu";
import { Pills } from "./Pills";
import { ProgressButton } from "./ProgressButton";
import css from "./ui.css?raw";
import { squirclePath } from "./squircle-path";
import { Switch } from "./Switch";

const wait = (ms: number) => act(() => new Promise((done) => setTimeout(done, ms)));
/** A click made by a screen reader or a key, which has no press behind it. */
const assistiveClick = (button: Element) => fireEvent.click(button, { detail: 0 });

describe("hold to confirm", () => {
  const hold = (seconds = 0.15, disabled = false) => {
    const confirm = vi.fn();
    render(<HoldButton action="delete" seconds={seconds} disabled={disabled} onConfirm={confirm} />);
    return { confirm, button: screen.getByRole("button") };
  };

  it("confirms once after a full hold", async () => {
    const { confirm, button } = hold();
    fireEvent.pointerDown(button, { button: 0 });
    await waitFor(() => expect(confirm).toHaveBeenCalledOnce());
    fireEvent.pointerUp(button);
    fireEvent.click(button, { detail: 1 });
    await wait(200);
    expect(confirm).toHaveBeenCalledOnce();
  });

  it.each(["pointerUp", "pointerLeave", "pointerCancel", "blur"] as const)("%s cancels", async (end) => {
    const { confirm, button } = hold(0.3);
    fireEvent.pointerDown(button, { button: 0 });
    await wait(60);
    fireEvent[end](button);
    await wait(400);
    expect(confirm).not.toHaveBeenCalled();
  });

  it.each([" ", "Enter"])("works by holding the key '%s', and letting go cancels", async (key) => {
    const { confirm, button } = hold();
    fireEvent.keyDown(button, { key });
    fireEvent.keyUp(button, { key });
    await wait(250);
    expect(confirm).not.toHaveBeenCalled();
    fireEvent.keyDown(button, { key });
    fireEvent.keyDown(button, { key, repeat: true });
    await waitFor(() => expect(confirm).toHaveBeenCalledOnce());
  });

  it("asks a screen reader to press a second time", () => {
    const { confirm, button } = hold();
    assistiveClick(button);
    expect(confirm).not.toHaveBeenCalled();
    expect(screen.getByRole("status").textContent).toBe("Press again to delete");
    assistiveClick(button);
    expect(confirm).toHaveBeenCalledOnce();
  });

  it("an ordinary short click never confirms", () => {
    const { confirm, button } = hold();
    for (let i = 0; i < 3; i++) fireEvent.click(button, { detail: 1 });
    expect(confirm).not.toHaveBeenCalled();
  });

  it("does nothing while disabled", async () => {
    const { confirm, button } = hold(0.05, true);
    fireEvent.pointerDown(button, { button: 0 });
    assistiveClick(button);
    assistiveClick(button);
    await wait(150);
    expect(confirm).not.toHaveBeenCalled();
  });
});

describe("switch", () => {
  it("has a name and a state, and waits while busy", () => {
    const change = vi.fn();
    const view = (busy: boolean) => (
      <>
        <b id="name">Files</b>
        <Switch checked labelledBy="name" busy={busy} onChange={change} />
      </>
    );
    const { rerender } = render(view(true));
    const button = screen.getByRole("switch", { name: "Files" });
    expect(button.getAttribute("aria-checked")).toBe("true");
    fireEvent.click(button);
    expect(change).not.toHaveBeenCalled();
    rerender(view(false));
    fireEvent.click(button);
    expect(change).toHaveBeenCalledWith(false);
  });
});

describe("pills", () => {
  it("a choice moves with the arrow keys and wraps around", () => {
    function Look() {
      const [value, setValue] = useState<"a" | "b" | "c">("a");
      const items = (["a", "b", "c"] as const).map((id) => ({ id, label: id }));
      return <Pills kind="choice" label="Look" value={value} onChange={setValue} items={items} />;
    }
    render(<Look />);
    const group = screen.getByRole("radiogroup", { name: "Look" });
    const chosen = () => screen.getByRole("radio", { checked: true });
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(chosen().textContent).toBe("c");
    expect(document.activeElement).toBe(chosen());
    fireEvent.keyDown(group, { key: "ArrowRight" });
    expect(chosen().textContent).toBe("a");
    expect(screen.getAllByRole("radio").filter((radio) => radio.tabIndex === 0)).toEqual([chosen()]);
  });
});

describe("menu", () => {
  const open = () => {
    const pick = vi.fn();
    render(<Menu items={["Folder", "Files"].map((label) => ({ label, onSelect: () => pick(label) }))}>Scan</Menu>);
    const trigger = screen.getByRole("button", { name: "Scan" });
    trigger.focus();
    fireEvent.keyDown(trigger, { key: "ArrowDown" });
    return { pick, trigger, menu: screen.getByRole("menu", { name: "Scan" }) };
  };

  it("opens, moves and wraps with the keyboard", () => {
    const { pick, trigger, menu } = open();
    const at = () => document.activeElement?.textContent;
    expect(at()).toBe("Folder");
    for (const [key, label] of [["ArrowUp", "Files"], ["ArrowDown", "Folder"], ["End", "Files"], ["Home", "Folder"]] as const) {
      fireEvent.keyDown(menu, { key });
      expect(at()).toBe(label);
    }
    fireEvent.click(document.activeElement!);
    expect(pick).toHaveBeenCalledWith("Folder");
    expect(document.activeElement).toBe(trigger);
  });

  it("Escape closes it and gives the focus back, a press outside only closes it", async () => {
    const { pick, trigger, menu } = open();
    fireEvent.keyDown(menu, { key: "Escape" });
    expect(document.activeElement).toBe(trigger);
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    fireEvent.click(trigger);
    fireEvent.pointerDown(document.body);
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
    expect(pick).not.toHaveBeenCalled();
  });
});

describe("button progress", () => {
  it("cannot be pressed twice, and says how it ended", () => {
    const press = vi.fn();
    const { rerender } = render(<ProgressButton progress={{ kind: "working", label: "Checked 1 of 2", part: 0.5 }} onPress={press}>Scan</ProgressButton>);
    fireEvent.click(screen.getByRole("button"));
    expect(press).not.toHaveBeenCalled();
    rerender(<ProgressButton progress={{ kind: "failed", label: "Scan stopped" }} onPress={press}>Scan</ProgressButton>);
    expect(screen.getByRole("status").textContent).toBe("Scan stopped");
  });
});

describe("liquid button", () => {
  const pour = (answer: () => Promise<boolean>) => {
    const press = vi.fn(answer);
    render(<LiquidButton waiting="Waiting" done="Trusted" onPress={press}>Trust</LiquidButton>);
    fireEvent.click(screen.getByRole("button"));
    fireEvent.click(screen.getByRole("button"));
    return press;
  };
  it("stays full after a yes and asks only once", async () => {
    const press = pour(async () => true);
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Trusted"), { timeout: 3000 });
    expect(press).toHaveBeenCalledOnce();
  });
  it.each([async () => false, () => Promise.reject(new Error("no"))])("drains and can be pressed again after a no", async (answer) => {
    const press = pour(answer);
    await waitFor(() => expect(press).toHaveBeenCalled(), { timeout: 3000 });
    await waitFor(() => expect(screen.getByRole("button").getAttribute("aria-disabled")).toBe("false"));
    expect(screen.getByRole("status").textContent).toBe("");
  });
});

describe("skeleton handoff", () => {
  it("says that it is loading and hides the placeholders", async () => {
    const view = (ready: boolean) => <Handoff ready={ready} skeleton={<i>bones</i>}>Content</Handoff>;
    const { rerender, container } = render(view(false));
    expect(container.firstElementChild?.getAttribute("aria-busy")).toBe("true");
    expect(screen.getByRole("status").textContent).toBe("Loading");
    expect(screen.getByText("bones").parentElement?.getAttribute("aria-hidden")).toBe("true");
    rerender(view(true));
    expect(screen.getByText("Content")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("bones")).toBeNull());
  });
});

describe("squircle", () => {
  it("bulges further out than a circle and stays inside its box", () => {
    const points = squirclePath(100, 60, 20).slice(1, -1).split("L").map((point) => point.split(" ").map(Number));
    for (const [x, y] of points) {
      expect(x! >= 0 && x! <= 100 && y! >= 0 && y! <= 60).toBe(true);
    }
    // The middle of the top right corner: a circle would be at 80 + 20 * 0.707 = 94.14.
    expect(points[6]![0]).toBeCloseTo(80 + 20 * Math.SQRT1_2 ** 0.5, 1);
  });
  it("never bends more than half the short side", () => {
    expect(squirclePath(40, 20, 999)).toBe(squirclePath(40, 20, 10));
    expect(squirclePath(0, 20, 5)).toBe("");
  });
});

describe("colours", () => {
  const tokens = (block: string) => Object.fromEntries([...block.matchAll(/--([\w-]+): (#[0-9a-f]{6})/g)].map((found) => [found[1]!, found[2]!]));
  const [light, dark] = [css.match(/:root \{[^}]*/)![0], css.match(/:root\[data-look="dark"\] \{[^}]*/)![0]].map(tokens);
  const luminance = (hex: string) => {
    const [r, g, b] = [1, 3, 5].map((at) => parseInt(hex.slice(at, at + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
  };
  const contrast = (a: string, b: string) => {
    const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (high! + 0.05) / (low! + 0.05);
  };
  const text = [
    ["text", "bg"], ["muted", "bg"], ["text", "quiet"], ["muted", "quiet"], ["text", "quiet-hover"], ["text", "menu"],
    ["panel-text", "panel"], ["panel-muted", "panel"], ["on-accent", "accent"], ["on-accent", "accent-track"],
    ["accent-text", "bg"], ["accent-text", "quiet"], ["danger", "bg"], ["danger", "quiet"], ["danger", "quiet-hover"], ["on-danger", "danger"],
  ];
  it.each(text.flatMap(([a, b]) => [["light", a!, b!, light!], ["dark", a!, b!, dark!]] as const))("%s: %s on %s can be read (4.5)", (_look, a, b, colours) => {
    expect(contrast(colours[a]!, colours[b]!)).toBeGreaterThanOrEqual(4.5);
  });
  it.each([["light", light!], ["dark", dark!]] as const)("%s: a switch that is off can be seen (3)", (_look, colours) => {
    expect(contrast(colours.edge!, colours.bg!)).toBeGreaterThanOrEqual(3);
  });
});

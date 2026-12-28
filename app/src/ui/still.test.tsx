import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";

// Must be in place before Motion looks for the first time.
vi.hoisted(() => {
  window.matchMedia = ((query: string) => ({
    matches: query.includes("reduce"),
    media: query,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
  })) as unknown as typeof window.matchMedia;
});
import { HoldButton } from "./HoldButton";
import { LiquidButton } from "./LiquidButton";
import { ProgressButton } from "./ProgressButton";

const moves = (element: Element | null) => /scale|translate|rotate/.test((element as HTMLElement).style.transform);

it("with reduced motion, the fills fade instead of growing", async () => {
  const confirm = vi.fn();
  const { container } = render(
    <>
      <HoldButton action="delete" seconds={0.4} onConfirm={confirm} />
      <ProgressButton progress={{ kind: "working", label: "Half", part: 0.5 }} onPress={() => {}}>Scan</ProgressButton>
      <LiquidButton waiting="Waiting" done="Trusted" onPress={async () => true}>Trust</LiquidButton>
    </>,
  );
  const fill = container.querySelector<HTMLElement>(".hold-fill")!;
  fireEvent.pointerDown(screen.getByRole("button", { name: /Hold to delete/ }), { button: 0 });
  await waitFor(() => expect(Number(fill.style.opacity)).toBeGreaterThan(0.2));
  for (const part of [".hold-fill", ".progress-fill", ".liquid-body"]) expect(moves(container.querySelector(part))).toBe(false);
  expect(container.querySelector(".liquid-wave")).toBeNull();
  await waitFor(() => expect(confirm).toHaveBeenCalledOnce());
});

import { type AnimationPlaybackControls, animate, motion, useMotionValue, useReducedMotion } from "motion/react";
import { type KeyboardEvent, type MouseEvent, useEffect, useRef, useState } from "react";
import { Labels } from "./Labels";
import { Squircle } from "./Squircle";

type Props = {
  /** What happens, for example "delete". Used in "Hold to delete". */
  action: string;
  onConfirm: () => void;
  tone?: "danger" | "plain";
  seconds?: number;
  disabled?: boolean;
};

/**
 * Hold to confirm. Letting go early cancels. Space and Enter can be held too. Screen readers and switch devices
 * send a click without a press, and cannot hold, so for them a second click within five seconds confirms.
 */
export function HoldButton({ action, onConfirm, tone = "danger", seconds = 1.2, disabled = false }: Props) {
  const progress = useMotionValue(0);
  const still = useReducedMotion();
  const running = useRef<AnimationPlaybackControls | null>(null);
  const holding = useRef(false);
  const [say, setSay] = useState<"idle" | "short" | "again">("idle");

  useEffect(() => {
    if (say === "idle") return;
    const timer = setTimeout(() => setSay("idle"), say === "again" ? 5000 : 1800);
    return () => clearTimeout(timer);
  }, [say]);
  useEffect(() => () => running.current?.stop(), []);

  const start = () => {
    if (disabled || holding.current) return;
    holding.current = true;
    setSay("idle");
    running.current?.stop();
    running.current = animate(progress, 1, {
      duration: seconds * (1 - progress.get()),
      ease: "linear",
      onComplete: () => {
        if (!holding.current) return;
        holding.current = false;
        progress.set(0);
        onConfirm();
      },
    });
  };
  const cancel = () => {
    if (!holding.current) return;
    holding.current = false;
    running.current?.stop();
    running.current = animate(progress, 0, { duration: 0.22, ease: "easeOut" });
    setSay("short");
  };
  const key = (event: KeyboardEvent, act: () => void) => {
    if (event.key !== " " && event.key !== "Enter") return;
    event.preventDefault();
    if (!event.repeat) act();
  };
  const click = (event: MouseEvent) => {
    if (disabled || event.detail !== 0) return;
    if (say === "again") {
      setSay("idle");
      onConfirm();
    } else setSay("again");
  };

  const labels = { idle: `Hold to ${action}`, short: "Keep holding", again: `Press again to ${action}` };
  return (
    <Squircle
      as="button"
      radius={18}
      className={`button hold hold-${tone}`}
      aria-disabled={disabled}
      onPointerDown={(event: React.PointerEvent) => event.button === 0 && start()}
      onPointerUp={cancel}
      onPointerLeave={cancel}
      onPointerCancel={cancel}
      onBlur={cancel}
      onKeyDown={(event: KeyboardEvent) => key(event, start)}
      onKeyUp={(event: KeyboardEvent) => key(event, cancel)}
      onClick={click}
      onContextMenu={(event: MouseEvent) => event.preventDefault()}
      under={<motion.span className="hold-fill" style={still ? { opacity: progress } : { scaleX: progress }} />}
    >
      <Labels all={[labels.idle, labels.short]} now={labels[say]} />
      <span className="quiet" role="status">
        {say === "idle" ? "" : labels[say]}
      </span>
    </Squircle>
  );
}

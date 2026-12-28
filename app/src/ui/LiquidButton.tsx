import { animate, motion, useMotionValue, useMotionValueEvent, useReducedMotion, useTransform } from "motion/react";
import { useEffect, useRef, useState } from "react";
import { Labels } from "./Labels";
import { Squircle } from "./Squircle";

type Props = {
  children: string;
  /** Shown while waiting for the answer. */
  waiting: string;
  done: string;
  /** Resolves to false when the person changed their mind, and the liquid drains again. */
  onPress: () => Promise<boolean>;
};

/** Liquid button: pressing it pours cobalt in from below. It stays full once the choice is made. */
export function LiquidButton({ children, waiting, done, onPress }: Props) {
  const level = useMotionValue(0);
  // The body is taller than the button, so the wave is hidden both when empty and when full.
  const top = useTransform(level, (part) => `${100 - part * 122}%`);
  const still = useReducedMotion();
  const [state, setState] = useState<"empty" | "waiting" | "full">("empty");
  const [isCovered, setCovered] = useState(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => void (alive.current = false);
  }, []);
  useMotionValueEvent(level, "change", (part) => setCovered(part > 0.5));

  const press = async () => {
    if (state !== "empty") return;
    setState("waiting");
    const pour = animate(level, 1, { duration: 0.85, ease: [0.3, 0.1, 0.3, 1] });
    await pour;
    const agreed = await onPress().catch(() => false);
    if (!alive.current) return;
    setState(agreed ? "full" : "empty");
    if (!agreed) animate(level, 0, { duration: 0.5, ease: "easeIn" });
  };

  const label = { empty: children, waiting, full: done }[state];
  return (
    <Squircle
      as="button"
      radius={18}
      className="button liquid"
      data-covered={isCovered}
      aria-disabled={state !== "empty"}
      onClick={press}
      under={
        still ? (
          <motion.span className="liquid-body" style={{ opacity: level }} />
        ) : (
          <motion.span className="liquid-body" style={{ y: top }}>
            <svg className="liquid-wave liquid-back" viewBox="0 0 240 12" preserveAspectRatio="none">
              <path d={WAVE} />
            </svg>
            <svg className="liquid-wave" viewBox="0 0 240 12" preserveAspectRatio="none">
              <path d={WAVE} />
            </svg>
          </motion.span>
        )
      }
    >
      <Labels all={[children, waiting, done]} now={label} />
      <span className="quiet" role="status">
        {state === "empty" ? "" : label}
      </span>
    </Squircle>
  );
}

/** Four equal waves, so sliding by a quarter loops without a seam. */
const WAVE = `M0 6${"q15 -8 30 0t30 0".repeat(4)}V13H0Z`;

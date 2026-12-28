import { motion, useReducedMotion } from "motion/react";
import { squirclePath } from "./squircle-path";

/** Two posts and a bar, like the icon. The bar holds the gate shut while everything is guarded. */
export function Gate({ state }: { state: "shut" | "ajar" | "open" }) {
  const still = useReducedMotion();
  const angle = { shut: 0, ajar: -13, open: -38 }[state];
  return (
    <svg className="gate" viewBox="-14 -34 188 176" aria-hidden="true">
      {[24, 118].map((x) => (
        <path key={x} className="gate-post" transform={`translate(${x} 0)`} d={squirclePath(30, 128, 15)} />
      ))}
      <motion.g
        key={still ? state : "bar"}
        style={{ transformBox: "view-box", transformOrigin: "53px 98px" }}
        initial={still ? { opacity: 0, rotate: angle } : { rotate: -38 }}
        animate={{ opacity: 1, rotate: angle }}
        transition={{ type: "spring", visualDuration: 0.5, bounce: 0.32, opacity: { duration: 0.3 } }}
      >
        <path className="gate-gap" transform="translate(-6 43)" d={squirclePath(172, 42, 21)} />
        <path className="gate-bar" transform="translate(0 49)" d={squirclePath(160, 30, 15)} />
      </motion.g>
    </svg>
  );
}

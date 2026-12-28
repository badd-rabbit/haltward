import { motion, useAnimate, useReducedMotion } from "motion/react";
import { useEffect, useRef } from "react";
import { Squircle } from "./Squircle";

type Props = {
  checked: boolean;
  onChange: (next: boolean) => void;
  /** Ids of the texts that name and explain it. */
  labelledBy: string;
  describedBy?: string;
  busy?: boolean;
};

/** Toggle squash: the knob stretches while it travels, then settles. */
export function Switch({ checked, onChange, labelledBy, describedBy, busy = false }: Props) {
  const [knob, animate] = useAnimate<HTMLSpanElement>();
  const still = useReducedMotion();
  const before = useRef(checked);

  useEffect(() => {
    if (before.current === checked) return;
    before.current = checked;
    if (still) animate(knob.current, { opacity: [0, 1] }, { duration: 0.2 });
    else
      animate(
        knob.current,
        { scaleX: [1, 1.42, 0.9, 1], scaleY: [1, 0.76, 1.08, 1] },
        { duration: 0.42, times: [0, 0.35, 0.72, 1], ease: "easeOut" },
      );
  }, [checked, still, animate, knob]);

  return (
    <Squircle
      as="button"
      radius={999}
      role="switch"
      aria-checked={checked}
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      aria-disabled={busy}
      className="switch"
      onClick={() => !busy && onChange(!checked)}
    >
      <motion.span
        className="switch-travel"
        initial={false}
        animate={{ x: checked ? 20 : 0 }}
        transition={{ type: "spring", visualDuration: 0.24, bounce: 0.18 }}
      >
        <span ref={knob} className="switch-knob">
          <Squircle as="span" radius={999} />
        </span>
      </motion.span>
    </Squircle>
  );
}

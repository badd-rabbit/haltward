import { motion, useReducedMotion } from "motion/react";
import { Labels } from "./Labels";
import { Squircle } from "./Squircle";

export type Progress =
  | { kind: "idle" }
  /** `part` goes from 0 to 1, or is null while the size of the work is unknown. */
  | { kind: "working"; label: string; part: number | null }
  | { kind: "done" | "failed"; label: string };

type Props = { children: string; progress: Progress; onPress: () => void; disabled?: boolean; tone?: "accent" | "plain" };

/** Button progress: the button itself shows how far the work is, then how it ended. */
export function ProgressButton({ children, progress, onPress, disabled = false, tone = "accent" }: Props) {
  const still = useReducedMotion();
  const working = progress.kind === "working";
  const part = working ? progress.part : null;
  const label = progress.kind === "idle" ? children : progress.label;
  return (
    <Squircle
      as="button"
      radius={18}
      className={`button progress progress-${tone}`}
      data-state={progress.kind}
      aria-disabled={working || disabled}
      onClick={() => !working && !disabled && onPress()}
      under={
        working && (
          <motion.span
            className={part === null ? "progress-fill progress-unknown" : "progress-fill"}
            initial={still ? { opacity: 0 } : { scaleX: 0 }}
            animate={still ? { opacity: part ?? 0.5 } : { scaleX: part ?? 1 }}
            transition={{ duration: 0.2, ease: "easeOut" }}
          />
        )
      }
    >
      {progress.kind === "done" && <Mark d="M4.5 10.5l3.6 3.6 7.4-8" />}
      {progress.kind === "failed" && <Mark d="M10 4.5v7M10 15.2v.1" />}
      <Labels all={[children]} now={label} />
      <span className="quiet" role="status">
        {progress.kind === "done" || progress.kind === "failed" ? label : ""}
      </span>
    </Squircle>
  );
}

/** Draws itself, so the end of the work is noticed. */
function Mark({ d }: { d: string }) {
  const still = useReducedMotion();
  return (
    <svg className="icon" viewBox="0 0 20 20" aria-hidden="true">
      <motion.path d={d} initial={still ? { opacity: 0 } : { pathLength: 0 }} animate={still ? { opacity: 1 } : { pathLength: 1 }} transition={{ duration: 0.28 }} />
    </svg>
  );
}

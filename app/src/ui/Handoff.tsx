import { AnimatePresence, motion } from "motion/react";
import type { ReactNode } from "react";
import { Squircle } from "./Squircle";

/** Skeleton handoff: placeholders and content share one place, so content fades in without a jump. */
export function Handoff({ ready, skeleton, children }: { ready: boolean; skeleton: ReactNode; children: ReactNode }) {
  return (
    <div className="handoff" aria-busy={!ready}>
      <span className="quiet" role="status">
        {ready ? "" : "Loading"}
      </span>
      <AnimatePresence initial={false}>
        {ready ? (
          <motion.div key="content" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.24 }}>
            {children}
          </motion.div>
        ) : (
          <motion.div key="skeleton" aria-hidden="true" exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
            {skeleton}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

export function Bone({ width, height = 12, radius = 6 }: { width: number | string; height?: number; radius?: number }) {
  return <Squircle as="span" radius={radius} className="bone" style={{ width, height }} />;
}

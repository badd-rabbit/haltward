import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState } from "react";
import { explain, isFault } from "../bridge";
import { useGuard } from "../guard";
import { Gate } from "../ui/Gate";
import { Icon } from "../ui/icons";
import { type Progress, ProgressButton } from "../ui/ProgressButton";
import { Squircle } from "../ui/Squircle";

/** First run: say what it does, turn it on, then help with the one question macOS asks. */
export function Setup({ onDone }: { onDone: () => void }) {
  const { bridge, running, status, refresh } = useGuard();
  const [progress, setProgress] = useState<Progress>({ kind: "idle" });
  const [problem, setProblem] = useState("");
  const title = useRef<HTMLHeadingElement>(null);
  const files = status?.guards.find((guard) => guard.name === "Files");
  const step = !running ? "start" : files?.state === "needs_permission" || files?.state === "failed" ? "allow" : "done";

  // People who cannot see the change hear the new title.
  const last = useRef(step);
  useEffect(() => {
    if (last.current !== step) title.current?.focus();
    last.current = step;
  }, [step]);

  const install = async () => {
    setProblem("");
    setProgress({ kind: "working", label: "Turning on", part: null });
    try {
      await bridge.admin({ do: "install" });
      await refresh();
    } catch (error) {
      setProblem(isFault(error) && error.kind === "cancelled" ? "Haltward is still off. It needs your password once, to guard the whole computer." : explain(error));
    }
    setProgress({ kind: "idle" });
  };

  return (
    <main className="setup">
      <Gate state={{ start: "open", allow: "ajar", done: "shut" }[step] as "open" | "ajar" | "shut"} />
      <AnimatePresence mode="wait" initial={false}>
        <motion.div key={step} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
          {step === "start" && (
            <>
              <h1 ref={title} tabIndex={-1}>
                A quiet guard for your computer
              </h1>
              <p>Haltward runs in the background and steps in when something is dangerous:</p>
              <ul>
                <li>
                  <Icon name="stopped" /> Commands that steal passwords, even ones you were tricked into pasting
                </li>
                <li>
                  <Icon name="file" /> New files that are known malware
                </li>
                <li>
                  <Icon name="guards" /> Websites known for stealing passwords or money
                </li>
              </ul>
              <p>Your files, commands and browsing stay on this computer. Keep your antivirus on too.</p>
              {problem && <p role="alert">{problem}</p>}
              <div className="actions">
                <ProgressButton progress={progress} onPress={install}>
                  Turn protection on
                </ProgressButton>
                <Squircle as="button" radius={18} className="button" onClick={onDone}>
                  Not now
                </Squircle>
              </div>
            </>
          )}
          {step === "allow" && (
            <>
              <h1 ref={title} tabIndex={-1}>
                Click Allow when macOS asks
              </h1>
              <p>Haltward is on. macOS now asks whether it may look in Downloads and Desktop, because that is where new files arrive.</p>
              <p>No question on your screen? Switch both folders on for Haltward in System Settings. It can take a minute to notice.</p>
              <div className="actions">
                <Squircle as="button" radius={18} className="button button-accent" onClick={() => bridge.openPrivacySettings()}>
                  Open System Settings
                </Squircle>
                <Squircle as="button" radius={18} className="button" onClick={onDone}>
                  Do this later
                </Squircle>
              </div>
            </>
          )}
          {step === "done" && (
            <>
              <h1 ref={title} tabIndex={-1}>
                Your computer is guarded
              </h1>
              <p>You can close this window. If something dangerous turns up, you get one short message that says what happened.</p>
              <div className="actions">
                <Squircle as="button" radius={18} className="button button-accent" onClick={onDone}>
                  Open Haltward
                </Squircle>
              </div>
            </>
          )}
        </motion.div>
      </AnimatePresence>
    </main>
  );
}

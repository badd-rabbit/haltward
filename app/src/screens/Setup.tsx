import { AnimatePresence, motion } from "motion/react";
import { useEffect, useRef, useState } from "react";
import { explain, isFault } from "../bridge";
import { useGuard } from "../guard";
import { Gate } from "../ui/Gate";
import { Icon } from "../ui/icons";
import { type Progress, ProgressButton } from "../ui/ProgressButton";
import { Squircle } from "../ui/Squircle";
import { askedFor, systemOf } from "../words";

/** First run: say what it does, turn it on, then help with the one question macOS asks. */
export function Setup({ onDone }: { onDone: () => void }) {
  const { bridge, running, status, refresh } = useGuard();
  const [progress, setProgress] = useState<Progress>({ kind: "idle" });
  const [problem, setProblem] = useState("");
  /** Undefined until known. */
  const [terminal, setTerminal] = useState<boolean | null | undefined>();
  const [allowLater, setAllowLater] = useState(false);
  const files = status?.guards.find((guard) => guard.name === "Files");
  // Only macOS keeps folders private from the guard.
  const mustAllow = systemOf(navigator.userAgent) === "mac" && (files?.state === "needs_permission" || files?.state === "failed");
  const next = !running ? "start" : mustAllow && !allowLater ? "allow" : terminal === false ? "terminal" : "done";

  useEffect(() => {
    if (!running) return;
    let left = false;
    bridge.terminal().then(
      (on) => !left && setTerminal(on),
      () => !left && setTerminal(null),
    );
    return () => {
      left = true;
    };
  }, [bridge, running]);

  const last = useRef<typeof next>("start");
  // Stay where we are until it is known whether there is something to offer.
  const step = next === "done" && terminal === undefined ? last.current : next;
  useEffect(() => {
    last.current = step;
  }, [step]);

  const install = async () => {
    setProblem("");
    setProgress({ kind: "working", label: "Turning on", part: null });
    try {
      await bridge.admin({ do: "install" });
      await refresh();
    } catch (error) {
      setProblem(isFault(error) && error.kind === "cancelled" ? `Haltward is still off. It needs your ${askedFor()} once, to guard the whole computer.` : explain(error));
    }
    setProgress({ kind: "idle" });
  };

  const finish = () => (allowLater ? onDone() : setTerminal(null));
  const checkCommands = async () => {
    setProblem("");
    setProgress({ kind: "working", label: "Turning on", part: null });
    try {
      await bridge.setTerminal(true);
      finish();
    } catch (error) {
      setProblem(explain(error));
    }
    setProgress({ kind: "idle" });
  };

  return (
    <main className="setup">
      <Gate state={{ start: "open", allow: "ajar", terminal: "shut", done: "shut" }[step] as "open" | "ajar" | "shut"} />
      <AnimatePresence mode="wait" initial={false}>
        <motion.div key={step} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.18 }}>
          {step === "start" && (
            <>
              <Title quiet>A quiet guard for your computer</Title>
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
              <Title>Click Allow when macOS asks</Title>
              <p>Haltward is on. macOS now asks whether it may look in Downloads and Desktop, because that is where new files arrive.</p>
              <p>No question on your screen? Switch both folders on for Haltward in System Settings. It can take a minute to notice.</p>
              <div className="actions">
                <Squircle as="button" radius={18} className="button button-accent" onClick={() => bridge.openPrivacySettings()}>
                  Open System Settings
                </Squircle>
                <Squircle as="button" radius={18} className="button" onClick={() => (terminal === false ? setAllowLater(true) : onDone())}>
                  Do this later
                </Squircle>
              </div>
            </>
          )}
          {step === "terminal" && (
            <>
              <Title>Do you use the terminal?</Title>
              <p>Haltward can check each command when you press Enter, before it runs. That helps most with commands copied from websites.</p>
              <p>It adds one line to your terminal's settings. You can turn it off under Guards at any time.</p>
              {problem && <p role="alert">{problem}</p>}
              <div className="actions">
                <ProgressButton progress={progress} onPress={checkCommands}>
                  Check my commands
                </ProgressButton>
                <Squircle as="button" radius={18} className="button" onClick={finish}>
                  No thanks
                </Squircle>
              </div>
            </>
          )}
          {step === "done" && (
            <>
              <Title>Your computer is guarded</Title>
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

/** The old step fades out before this appears, so it takes the focus itself. People who cannot see the change hear it. */
function Title({ quiet = false, children }: { quiet?: boolean; children: string }) {
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (!quiet) title.current?.focus();
  }, [quiet]);
  return (
    <h1 ref={title} tabIndex={-1}>
      {children}
    </h1>
  );
}

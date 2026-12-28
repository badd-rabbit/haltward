import { AnimatePresence, MotionConfig, motion } from "motion/react";
import { Component, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import type { Bridge, Choices } from "./bridge";
import { GuardProvider, useGuard } from "./guard";
import { Activity } from "./screens/Activity";
import { Guards } from "./screens/Guards";
import { Home, useScan } from "./screens/Home";
import { Quarantine } from "./screens/Quarantine";
import { Settings } from "./screens/Settings";
import { Setup } from "./screens/Setup";
import { Icon } from "./ui/icons";
import { Pills } from "./ui/Pills";
import { Squircle } from "./ui/Squircle";

const pages = ["home", "activity", "quarantine", "guards", "settings"] as const;
type Page = (typeof pages)[number];

export function App({ bridge }: { bridge: Bridge }) {
  const [message, setMessage] = useState<{ text: string; number: number } | null>(null);
  const say = useCallback((text: string) => setMessage((last) => ({ text, number: (last?.number ?? 0) + 1 })), []);
  useEffect(() => {
    if (!message) return;
    const timer = setTimeout(() => setMessage(null), 5000);
    return () => clearTimeout(timer);
  }, [message]);

  return (
    <MotionConfig reducedMotion="user">
      <div className="drag" data-tauri-drag-region />
      <GuardProvider bridge={bridge} say={say}>
        <SafetyNet>
          <Window />
        </SafetyNet>
      </GuardProvider>
      <div role="status">
        <AnimatePresence>
          {message && (
            <motion.div
              key={message.number}
              className="toast"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.2 }}
            >
              <Squircle radius={24}>{message.text}</Squircle>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}

/** A blank window would look as if the guard had stopped too. */
class SafetyNet extends Component<{ children: ReactNode }, { broken: boolean }> {
  state = { broken: false };
  static getDerivedStateFromError = () => ({ broken: true });
  render() {
    if (!this.state.broken) return this.props.children;
    return (
      <main className="setup" role="alert">
        <h1>This window ran into a problem</h1>
        <p>The guard works separately and is not affected.</p>
        <div className="actions">
          <Squircle as="button" radius={18} className="button button-accent" onClick={() => location.reload()}>
            Open it again
          </Squircle>
        </div>
      </main>
    );
  }
}

function useLook(look: Choices["look"] | undefined) {
  useEffect(() => {
    const system = window.matchMedia("(prefers-color-scheme: dark)");
    const show = () => {
      const dark = look === "dark" || (look !== "light" && system.matches);
      document.documentElement.dataset.look = dark ? "dark" : "light";
    };
    show();
    system.addEventListener("change", show);
    return () => system.removeEventListener("change", show);
  }, [look]);
}

function Window() {
  const { bridge, held, running, say } = useGuard();
  const [choices, setChoices] = useState<Choices | null>(null);
  const [page, setPage] = useState<Page>("home");
  const [setup, setSetup] = useState(false);
  const main = useRef<HTMLElement>(null);
  const scan = useScan();
  useLook(choices?.look);

  useEffect(() => {
    bridge.choices().then((choices) => {
      setChoices(choices);
      setSetup(!choices.welcomed);
    });
  }, [bridge]);
  const { start } = scan;
  useEffect(
    () =>
      bridge.onGo((where) => {
        if (where === "scan") {
          setPage("home");
          void start("downloads");
        } else if (pages.includes(where as Page)) setPage(where as Page);
      }),
    [bridge, start],
  );
  useEffect(() => {
    if (main.current) main.current.scrollTop = 0;
  }, [page]);

  const save = (next: Choices) => {
    setChoices(next);
    bridge.saveChoices(next).catch(() => say("That choice could not be saved."));
  };

  if (!choices || (setup && running === null)) return null;
  if (setup)
    return (
      <Setup
        onDone={() => {
          setSetup(false);
          save({ ...choices, welcomed: true });
        }}
      />
    );
  return (
    <div className="window">
      <div className="side">
        <Pills<Page>
          kind="pages"
          label="Pages"
          value={page}
          onChange={setPage}
          items={[
            { id: "home", label: "Home", icon: <Icon name="home" /> },
            { id: "activity", label: "Activity", icon: <Icon name="activity" /> },
            { id: "quarantine", label: "Quarantine", icon: <Icon name="quarantine" />, count: held?.length },
            { id: "guards", label: "Guards", icon: <Icon name="guards" /> },
            { id: "settings", label: "Settings", icon: <Icon name="settings" /> },
          ]}
        />
      </div>
      <main ref={main} className="page">
        {page === "home" && <Home scan={scan} onGuards={() => setPage("guards")} onRepair={() => setSetup(true)} />}
        {page === "activity" && <Activity />}
        {page === "quarantine" && <Quarantine />}
        {page === "guards" && <Guards />}
        {page === "settings" && <Settings choices={choices} onChange={save} />}
      </main>
    </div>
  );
}

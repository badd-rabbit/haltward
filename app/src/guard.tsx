import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { type Bridge, type Happening, type Held, isFault, type Status } from "./bridge";

const LOOK_EVERY = 3000;

export type Known = {
  bridge: Bridge;
  /** Null until the first answer. */
  running: boolean | null;
  status: Status | null;
  history: Happening[] | null;
  held: Held[] | null;
  refresh: () => Promise<void>;
  /** Says one sentence in the corner. */
  say: (message: string) => void;
};

const Context = createContext<Known | null>(null);

export function useGuard(): Known {
  const known = useContext(Context);
  if (!known) throw new Error("useGuard needs a GuardProvider");
  return known;
}

export function GuardProvider({ bridge, say, children }: { bridge: Bridge; say: Known["say"]; children: ReactNode }) {
  const [running, setRunning] = useState<boolean | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [history, setHistory] = useState<Happening[] | null>(null);
  const [held, setHeld] = useState<Held[] | null>(null);
  const turn = useRef(0);

  const refresh = useCallback(async () => {
    const mine = ++turn.current;
    try {
      const [status, history, held] = await Promise.all([bridge.status(), bridge.history(), bridge.quarantine()]);
      // A slower, older answer must not replace a newer one.
      if (mine !== turn.current) return;
      setStatus(status);
      setHistory(history);
      setHeld(held);
      setRunning(true);
    } catch (error) {
      if (mine !== turn.current) return;
      if (!isFault(error)) console.error(error);
      setRunning(false);
      setStatus(null);
    }
  }, [bridge]);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    let ended = false;
    const look = async () => {
      if (document.visibilityState === "visible") await refresh();
      if (!ended) timer = setTimeout(look, LOOK_EVERY);
    };
    void look();
    const shown = () => document.visibilityState === "visible" && void refresh();
    document.addEventListener("visibilitychange", shown);
    const stop = bridge.onHappening(() => void refresh());
    return () => {
      ended = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", shown);
      stop();
    };
  }, [bridge, refresh]);

  const known = useMemo(
    () => ({ bridge, running, status, history, held, refresh, say }),
    [bridge, running, status, history, held, refresh, say],
  );
  return <Context.Provider value={known}>{children}</Context.Provider>;
}

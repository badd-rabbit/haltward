import { AnimatePresence, motion } from "motion/react";
import { type ReactNode, useEffect, useState } from "react";
import { explain, isFault, type SwitchName } from "../bridge";
import { useGuard } from "../guard";
import { Bone, Handoff } from "../ui/Handoff";
import { HoldButton } from "../ui/HoldButton";
import { type Progress, ProgressButton } from "../ui/ProgressButton";
import { Squircle } from "../ui/Squircle";
import { Switch } from "../ui/Switch";
import { askedFor, clean, stateWord } from "../words";
import { NotRunning } from "./shared";

const about: { id: SwitchName; name: string; what: string; without: string }[] = [
  { id: "commands", name: "Commands", what: "Stops programs that follow a known attack pattern.", without: "Pasted commands that steal passwords will not be stopped." },
  { id: "files", name: "Files", what: "Locks away new files that are known malware.", without: "New files will not be checked until you turn this on again." },
  { id: "links", name: "Links", what: "Refuses websites known for stealing passwords or money.", without: "Known phishing websites will open like any other." },
  { id: "updates", name: "Updates", what: "Installs new versions of Haltward by itself.", without: "Fixes and new checks will not reach this computer until you install them yourself." },
];

export function Guards() {
  const { bridge, status, running, refresh, say } = useGuard();
  const [wanted, setWanted] = useState<{ id: string; on: boolean } | null>(null);
  const [terminal, setTerminal] = useState<boolean | null>(null);
  const [update, setUpdate] = useState<Progress>({ kind: "idle" });

  useEffect(() => {
    let left = false;
    bridge.terminal().then((on) => !left && setTerminal(on), () => {});
    return () => {
      left = true;
    };
  }, [bridge]);

  const turn = async (id: string, on: boolean, change: () => Promise<unknown>) => {
    setWanted({ id, on });
    try {
      await change();
    } catch (error) {
      if (!isFault(error) || error.kind !== "cancelled") say(explain(error));
    }
    setWanted(null);
  };
  const updateList = async () => {
    setUpdate({ kind: "working", label: "Looking for a newer list", part: null });
    try {
      say(await bridge.updateThreats());
      setUpdate({ kind: "done", label: "Up to date" });
      await refresh();
    } catch (error) {
      say(explain(error));
      setUpdate({ kind: "failed", label: "Not updated" });
    }
    setTimeout(() => setUpdate({ kind: "idle" }), 2600);
  };

  if (running === false) return <NotRunning title="Guards" />;
  const list = status?.guards.find((guard) => guard.name === "Threat list");
  return (
    <>
      <h1 className="page-title">Guards</h1>
      <p className="page-note">Changing any of the first four needs your {askedFor() === "password" ? "computer password" : "permission"}, so nothing else can do it for you.</p>
      <Handoff ready={status !== null} skeleton={<GuardsSkeleton />}>
        {about.map(({ id, name, what, without }) => {
          const guard = status?.guards.find((guard) => guard.name === name);
          if (!guard) return null;
          const change = (on: boolean) => async () => {
            await bridge.admin({ do: "switch", guard: id, on });
            await refresh();
          };
          return (
            <GuardRow
              key={id}
              id={id}
              name={name}
              on={wanted?.id === id ? wanted.on : guard.state !== "off"}
              busy={wanted !== null}
              without={without}
              onTurn={(on) => turn(id, on, change(on))}
            >
              {what} {guard.state !== "on" && guard.state !== "off" && `${stateWord[guard.state]}. ${clean(guard.detail)}`}
            </GuardRow>
          );
        })}
        {terminal !== null && (
          <GuardRow
            id="terminal"
            name="Terminal"
            on={wanted?.id === "terminal" ? wanted.on : terminal}
            busy={wanted !== null}
            without="Dangerous commands will be stopped after they start, not before. A very quick one can get through."
            onTurn={(on) =>
              turn("terminal", on, async () => {
                say(await bridge.setTerminal(on));
                setTerminal(on);
              })
            }
          >
            Checks a command when you press Enter, before it runs. Works in terminal windows you open from then on.
          </GuardRow>
        )}
        {list && (
          <section className="setting">
            <div>
              <h2>Threat list</h2>
              <p>{clean(list.detail)}</p>
            </div>
            <ProgressButton tone="plain" progress={update} onPress={updateList}>
              Look for a newer list
            </ProgressButton>
          </section>
        )}
      </Handoff>
    </>
  );
}

type Row = { id: string; name: string; on: boolean; busy: boolean; without: string; onTurn: (on: boolean) => void; children: ReactNode };

/** Turning on is one click. Turning off says what is lost and needs a hold. */
function GuardRow({ id, name, on, busy, without, onTurn, children }: Row) {
  const [asking, setAsking] = useState(false);
  const turn = (next: boolean) => {
    setAsking(false);
    onTurn(next);
  };
  return (
    <section className="setting">
      <div>
        <h2 id={`${id}-name`}>{name}</h2>
        <p id={`${id}-about`}>{children}</p>
      </div>
      <Switch
        checked={on}
        busy={busy}
        labelledBy={`${id}-name`}
        describedBy={`${id}-about`}
        onChange={(next) => (next ? turn(true) : setAsking(!asking))}
      />
      <AnimatePresence initial={false}>
        {asking && (
          <motion.div
            className="setting-more"
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2, ease: "easeOut" }}
          >
            <div>
              <p>{without}</p>
              <HoldButton action="turn off" onConfirm={() => turn(false)} />
              <Squircle as="button" radius={18} className="button" onClick={() => setAsking(false)}>
                Keep it on
              </Squircle>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}

function GuardsSkeleton() {
  return (
    <>
      {[0, 1, 2, 3, 4].map((line) => (
        <div key={line} className="setting" style={{ height: 80 }}>
          <div style={{ display: "grid", gap: 12 }}>
            <Bone width={96} height={14} />
            <Bone width={320} />
          </div>
          <Bone width={48} height={28} radius={14} />
        </div>
      ))}
    </>
  );
}

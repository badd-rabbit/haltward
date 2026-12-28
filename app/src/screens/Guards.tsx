import { AnimatePresence, motion } from "motion/react";
import { useState } from "react";
import { explain, isFault, type SwitchName } from "../bridge";
import { useGuard } from "../guard";
import { Bone, Handoff } from "../ui/Handoff";
import { HoldButton } from "../ui/HoldButton";
import { type Progress, ProgressButton } from "../ui/ProgressButton";
import { Squircle } from "../ui/Squircle";
import { Switch } from "../ui/Switch";
import { clean, stateWord } from "../words";
import { NotRunning } from "./shared";

const about: { id: SwitchName; name: string; what: string; without: string }[] = [
  { id: "commands", name: "Commands", what: "Stops programs that follow a known attack pattern.", without: "Pasted commands that steal passwords will not be stopped." },
  { id: "files", name: "Files", what: "Locks away new files that are known malware.", without: "New files will not be checked until you turn this on again." },
  { id: "links", name: "Links", what: "Refuses websites known for stealing passwords or money.", without: "Known phishing websites will open like any other." },
];

export function Guards() {
  const { bridge, status, running, refresh, say } = useGuard();
  const [asking, setAsking] = useState<SwitchName | null>(null);
  const [wanted, setWanted] = useState<{ id: SwitchName; on: boolean } | null>(null);
  const [update, setUpdate] = useState<Progress>({ kind: "idle" });

  const turn = async (id: SwitchName, on: boolean) => {
    setAsking(null);
    setWanted({ id, on });
    try {
      await bridge.admin({ do: "switch", guard: id, on });
      await refresh();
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
      <p className="page-note">Changing a guard needs your computer password, so nothing else can do it for you.</p>
      <Handoff ready={status !== null} skeleton={<GuardsSkeleton />}>
        {about.map(({ id, name, what, without }) => {
          const guard = status?.guards.find((guard) => guard.name === name);
          if (!guard) return null;
          const on = wanted?.id === id ? wanted.on : guard.state !== "off";
          return (
            <section key={id} className="setting">
              <div>
                <h2 id={`${id}-name`}>{name}</h2>
                <p id={`${id}-about`}>
                  {what} {guard.state !== "on" && guard.state !== "off" && `${stateWord[guard.state]}. ${clean(guard.detail)}`}
                </p>
              </div>
              <Switch
                checked={on}
                busy={wanted !== null}
                labelledBy={`${id}-name`}
                describedBy={`${id}-about`}
                onChange={(next) => (next ? turn(id, true) : setAsking(asking === id ? null : id))}
              />
              <AnimatePresence initial={false}>
                {asking === id && (
                  <motion.div
                    className="setting-more"
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: "auto", opacity: 1 }}
                    exit={{ height: 0, opacity: 0 }}
                    transition={{ duration: 0.2, ease: "easeOut" }}
                  >
                    <div>
                      <p>{without}</p>
                      <HoldButton action="turn off" onConfirm={() => turn(id, false)} />
                      <Squircle as="button" radius={18} className="button" onClick={() => setAsking(null)}>
                        Keep it on
                      </Squircle>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </section>
          );
        })}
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

function GuardsSkeleton() {
  return (
    <>
      {[0, 1, 2, 3].map((line) => (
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

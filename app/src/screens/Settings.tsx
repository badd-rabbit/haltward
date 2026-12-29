import { useState } from "react";
import type { Choices, Look } from "../bridge";
import { explain } from "../bridge";
import { useGuard } from "../guard";
import { Pills } from "../ui/Pills";
import { type Progress, ProgressButton } from "../ui/ProgressButton";
import { Squircle } from "../ui/Squircle";
import { Switch } from "../ui/Switch";
import { GATE_PLACE, systemOf } from "../words";

export function Settings({ choices, onChange }: { choices: Choices; onChange: (next: Choices) => void }) {
  const { bridge, status, say } = useGuard();
  const system = systemOf(navigator.userAgent);
  const [progress, setProgress] = useState<Progress>({ kind: "idle" });
  const update = async () => {
    setProgress({ kind: "working", label: "Looking for an update", part: null });
    try {
      say(await bridge.update());
      setProgress({ kind: "done", label: "Done" });
    } catch (error) {
      say(explain(error));
      setProgress({ kind: "failed", label: "Not updated" });
    }
    setTimeout(() => setProgress({ kind: "idle" }), 2600);
  };
  return (
    <>
      <h1 className="page-title">Settings</h1>
      <p className="page-note">How this window looks, and what to do with Haltward itself.</p>
      <section className="setting">
        <h2>Look</h2>
        <Pills<Look>
          kind="choice"
          label="Look"
          value={choices.look}
          onChange={(look) => onChange({ ...choices, look })}
          items={[
            { id: "system", label: "Same as system" },
            { id: "light", label: "Light" },
            { id: "dark", label: "Dark" },
          ]}
        />
      </section>
      <section className="setting">
        <div>
          <h2 id="menu-bar">Show in the {GATE_PLACE[system]}</h2>
          <p id="menu-bar-about">A small gate that opens this window. It comes back when you sign in.</p>
        </div>
        <Switch
          checked={choices.menu_bar}
          labelledBy="menu-bar"
          describedBy="menu-bar-about"
          onChange={(menu_bar) => onChange({ ...choices, menu_bar })}
        />
      </section>
      {status && (
        <section className="setting">
          <div>
            <h2>Update Haltward</h2>
            <p>This is version {status.version}. If there is a newer one, it is installed right away.</p>
          </div>
          <ProgressButton tone="plain" progress={progress} onPress={update}>
            Look for an update
          </ProgressButton>
        </section>
      )}
      <section className="setting">
        <div>
          <h2>Remove Haltward</h2>
          <p>{system === "linux" ? "" : "Opens the uninstaller. "}It puts your internet settings back and keeps quarantined files.</p>
        </div>
        <Squircle as="button" radius={18} className="button" onClick={() => bridge.openUninstaller().catch((error) => say(explain(error)))}>
          {system === "linux" ? "Remove" : "Open uninstaller"}
        </Squircle>
      </section>
      <p className="page-note" style={{ marginTop: 20 }}>
        Free and open source. Nothing about you leaves this computer.
      </p>
    </>
  );
}

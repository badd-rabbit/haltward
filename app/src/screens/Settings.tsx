import type { Choices, Look } from "../bridge";
import { explain } from "../bridge";
import { useGuard } from "../guard";
import { Pills } from "../ui/Pills";
import { Squircle } from "../ui/Squircle";
import { Switch } from "../ui/Switch";
import { GATE_PLACE, systemOf } from "../words";

export function Settings({ choices, onChange }: { choices: Choices; onChange: (next: Choices) => void }) {
  const { bridge, status, say } = useGuard();
  const system = systemOf(navigator.userAgent);
  return (
    <>
      <h1 className="page-title">Settings</h1>
      <p className="page-note">These change only this window. The guard works the same either way.</p>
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
        {status ? `Haltward ${status.version}. ` : ""}Free and open source. Nothing about you leaves this computer.
      </p>
    </>
  );
}

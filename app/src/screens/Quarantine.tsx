import { useState } from "react";
import { explain, type Held, isFault } from "../bridge";
import { useGuard } from "../guard";
import { Handoff } from "../ui/Handoff";
import { HoldButton } from "../ui/HoldButton";
import { Icon } from "../ui/icons";
import { Squircle } from "../ui/Squircle";
import { ago, clean, fileName } from "../words";
import { Empty, ListSkeleton, NotRunning } from "./shared";

export function Quarantine() {
  const { bridge, held, running, refresh, say } = useGuard();
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const act = async (file: Held, work: () => Promise<string>) => {
    setBusy(file.id);
    try {
      say(await work());
      await refresh();
    } catch (error) {
      if (!isFault(error) || error.kind !== "cancelled") say(explain(error));
    }
    setBusy(null);
  };

  if (running === false) return <NotRunning title="Quarantine" />;
  return (
    <>
      <h1 className="page-title">Quarantine</h1>
      <p className="page-note">Dangerous files Haltward locked away. They cannot run from here.</p>
      <Handoff ready={held !== null} skeleton={<ListSkeleton />}>
        {held?.length ? (
          <ul className="list">
            {held.map((file) => (
              <li key={file.id}>
                <Squircle className="row" data-open={open === file.id}>
                  <div className="row-head">
                    <span className="threat">
                      <Icon name="quarantined" />
                    </span>
                    <Squircle
                      as="button"
                      radius={8}
                      className="row-main"
                      aria-expanded={open === file.id}
                      onClick={() => setOpen(open === file.id ? null : file.id)}
                    >
                      <span className="row-title">{fileName(file.original)}</span>
                      <span className="row-sub">{clean(file.summary)}</span>
                    </Squircle>
                    <span className="row-time">{ago(file.time)}</span>
                  </div>
                  {open === file.id && (
                    <div className="row-more">
                      <p className="subject">{clean(file.original)}</p>
                      <p className="text">
                        Restoring puts it back there and trusts it from then on. Do that only if you are sure it is a mistake.
                      </p>
                      <div className="actions" style={{ marginTop: 0 }}>
                        <HoldButton action="delete" disabled={busy !== null} onConfirm={() => act(file, () => bridge.remove(file.id))} />
                        <HoldButton
                          action="restore"
                          tone="plain"
                          disabled={busy !== null}
                          onConfirm={() => act(file, () => bridge.admin({ do: "restore", id: file.id }))}
                        />
                      </div>
                    </div>
                  )}
                </Squircle>
              </li>
            ))}
          </ul>
        ) : (
          <Empty title="Nothing is locked away">If Haltward finds a dangerous file, you can delete it or put it back from here.</Empty>
        )}
      </Handoff>
    </>
  );
}

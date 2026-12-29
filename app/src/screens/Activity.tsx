import { useState } from "react";
import type { Happening } from "../bridge";
import { isFault, explain } from "../bridge";
import { useGuard } from "../guard";
import { Handoff } from "../ui/Handoff";
import { Icon } from "../ui/icons";
import { LiquidButton } from "../ui/LiquidButton";
import { Menu } from "../ui/Menu";
import { Pills } from "../ui/Pills";
import { Squircle } from "../ui/Squircle";
import { ago, askedFor, clean } from "../words";
import { Empty, ListSkeleton, NotRunning } from "./shared";

type Filter = "all" | "handled" | "you";
const belongs: Record<Filter, (event: Happening) => boolean> = {
  all: () => true,
  handled: (event) => event.outcome === "stopped" || event.outcome === "quarantined",
  you: (event) => event.outcome === "noticed" || event.outcome === "failed",
};

export function Activity() {
  const { history, running, say } = useGuard();
  const [filter, setFilter] = useState<Filter>("all");
  const [open, setOpen] = useState<string | null>(null);
  const events = (history ?? []).filter(belongs[filter]);

  const copy = (event: Happening) =>
    navigator.clipboard
      .writeText(`${event.title}\n${event.body}\n${event.subject}\n${event.rules.join(", ")}`)
      .then(() => say("Details copied."))
      .catch(() => say("The details could not be copied."));

  if (running === false) return <NotRunning title="Activity" />;
  return (
    <>
      <h1 className="page-title">Activity</h1>
      <p className="page-note">What Haltward found and what it did about it.</p>
      <div className="filters">
        <Pills
          kind="choice"
          label="Show"
          value={filter}
          onChange={setFilter}
          items={[
            { id: "all", label: "Everything" },
            { id: "handled", label: "Handled" },
            { id: "you", label: "For you to check" },
          ]}
        />
      </div>
      <Handoff ready={history !== null} skeleton={<ListSkeleton />}>
        {events.length === 0 ? (
          filter === "all" ? (
            <Empty title="Nothing has happened yet">When Haltward stops something or wants you to check it, it appears here.</Empty>
          ) : (
            <Empty title={filter === "you" ? "Nothing needs your attention" : "Nothing had to be stopped"}>Choose Everything to see the rest.</Empty>
          )
        ) : (
          <ul className="list">
            {events.map((event) => {
              const key = `${event.time} ${event.title} ${event.subject}`;
              return (
                <Row
                  key={key}
                  event={event}
                  open={open === key}
                  onToggle={() => setOpen(open === key ? null : key)}
                  onCopy={() => copy(event)}
                />
              );
            })}
          </ul>
        )}
      </Handoff>
    </>
  );
}

function Row({ event, open, onToggle, onCopy }: { event: Happening; open: boolean; onToggle: () => void; onCopy: () => void }) {
  const { bridge, say } = useGuard();
  const threat = event.outcome !== "noticed";
  const trust = async () => {
    try {
      await bridge.admin({ do: "allow_site", site: event.subject });
      say(`${event.subject} will not be blocked again.`);
      return true;
    } catch (error) {
      if (!isFault(error) || error.kind !== "cancelled") say(explain(error));
      return false;
    }
  };
  return (
    <li>
      <Squircle className="row" data-open={open}>
        <div className="row-head">
          <span className={threat ? "threat" : ""}>
            <Icon name={event.outcome} />
          </span>
          <Squircle as="button" radius={12} className="row-main" aria-expanded={open} onClick={onToggle}>
            <span className="row-title">{clean(event.title)}</span>
            {!open && <span className="row-sub subject">{clean(event.subject)}</span>}
          </Squircle>
          <span className="row-time">{ago(event.time)}</span>
          <Menu
            className="button button-icon"
            label={`More about: ${clean(event.title)}`}
            items={[
              { label: open ? "Hide details" : "Show details", icon: <Icon name="activity" />, onSelect: onToggle },
              { label: "Copy details", icon: <Icon name="copy" />, onSelect: onCopy },
            ]}
          >
            <Icon name="more" />
          </Menu>
        </div>
        {open && (
          <div className="row-more">
            <p className="text">{clean(event.body)}</p>
            <p className="subject">{clean(event.subject)}</p>
            {event.rules.includes("bad-website") && (
              <LiquidButton waiting={`Waiting for your ${askedFor()}`} done="Trusted" onPress={trust}>
                Trust this website
              </LiquidButton>
            )}
          </div>
        )}
      </Squircle>
    </li>
  );
}

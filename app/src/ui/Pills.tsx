import { motion } from "motion/react";
import { type KeyboardEvent, type ReactNode, useId, useRef } from "react";
import { Squircle } from "./Squircle";

export type Pill<T extends string> = { id: T; label: string; icon?: ReactNode; count?: number };

type Props<T extends string> = {
  items: Pill<T>[];
  value: T;
  onChange: (next: T) => void;
  label: string;
  /** `pages` for the sidebar, `choice` for one setting out of a few. */
  kind: "pages" | "choice";
};

/** Tap pill glide: one pill, which slides to whatever was chosen. */
export function Pills<T extends string>({ items, value, onChange, label, kind }: Props<T>) {
  const id = useId();
  const list = useRef<HTMLDivElement>(null);
  const choice = kind === "choice";

  const move = (event: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
    if (!choice || !step) return;
    event.preventDefault();
    const at = items.findIndex((item) => item.id === value);
    const next = (at + step + items.length) % items.length;
    onChange(items[next]!.id);
    list.current?.querySelectorAll<HTMLElement>("button")[next]?.focus();
  };

  return (
    <div
      ref={list}
      className={`pills pills-${kind}`}
      role={choice ? "radiogroup" : "navigation"}
      aria-label={label}
      onKeyDown={move}
    >
      {items.map((item) => {
        const active = item.id === value;
        const role = choice
          ? { role: "radio", "aria-checked": active, tabIndex: active ? 0 : -1 }
          : { "aria-current": active ? ("page" as const) : undefined };
        return (
          <Squircle
            as="button"
            key={item.id}
            radius={18}
            className="pill"
            data-active={active}
            onClick={() => onChange(item.id)}
            {...role}
          >
            {active && (
              <motion.span
                className="pill-glide"
                layoutId={id}
                layoutDependency={value}
                transition={{ type: "spring", visualDuration: 0.3, bounce: 0.2 }}
              >
                <Squircle as="span" radius={18} />
              </motion.span>
            )}
            {item.icon}
            <span>{item.label}</span>
            {!!item.count && (
              <span className="pill-count">
                {item.count}
                <span className="quiet"> items</span>
              </span>
            )}
          </Squircle>
        );
      })}
    </div>
  );
}

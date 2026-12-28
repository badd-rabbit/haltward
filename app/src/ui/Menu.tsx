import { AnimatePresence, motion } from "motion/react";
import { type KeyboardEvent, type ReactNode, useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Squircle } from "./Squircle";

export type MenuItem = { label: string; icon?: ReactNode; onSelect: () => void };

type Props = {
  items: MenuItem[];
  /** What the button shows. */
  children: ReactNode;
  /** Needed when the button shows only an icon. */
  label?: string;
  className?: string;
  disabled?: boolean;
};

const EDGE = 8;

/** Origin-aware menu: it grows out of the control that opened it, whichever side it ends up on. */
export function Menu({ items, children, label, className = "button", disabled = false }: Props) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [place, setPlace] = useState({ left: 0, top: 0, origin: "0 0" });
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const byKeyboard = useRef(false);

  const close = useCallback((refocus: boolean) => {
    setOpen(false);
    if (refocus) trigger.current?.focus();
  }, []);

  useLayoutEffect(() => {
    if (!open || !trigger.current || !menu.current) return;
    const from = trigger.current.getBoundingClientRect();
    // offset sizes ignore the scale it starts with.
    const { offsetWidth: width, offsetHeight: height } = menu.current;
    const left = Math.max(EDGE, Math.min(from.left, window.innerWidth - width - EDGE));
    const below = from.bottom + EDGE + height <= window.innerHeight - EDGE || from.top < height + EDGE * 2;
    const top = below ? from.bottom + EDGE : from.top - EDGE - height;
    setPlace({ left, top, origin: `${from.left + from.width / 2 - left}px ${below ? -EDGE : height + EDGE}px` });
    if (byKeyboard.current) menu.current.querySelector<HTMLElement>("[role=menuitem]")?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const outside = (event: Event) => {
      const at = event.target as Node;
      if (!menu.current?.contains(at) && !trigger.current?.contains(at)) close(false);
    };
    const away = () => close(false);
    document.addEventListener("pointerdown", outside);
    document.addEventListener("scroll", outside, true);
    window.addEventListener("resize", away);
    window.addEventListener("blur", away);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("scroll", outside, true);
      window.removeEventListener("resize", away);
      window.removeEventListener("blur", away);
    };
  }, [open, close]);

  const openKey = (event: KeyboardEvent) => {
    byKeyboard.current = true;
    if (event.key === "ArrowDown" && !disabled) {
      event.preventDefault();
      if (open) menu.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus();
      else setOpen(true);
    } else if (event.key === "Escape" && open) close(true);
  };
  const menuKey = (event: KeyboardEvent) => {
    if (event.key === "Tab") return close(true);
    const all = [...(menu.current?.querySelectorAll<HTMLElement>("[role=menuitem]") ?? [])];
    const at = all.indexOf(document.activeElement as HTMLElement);
    const to = { ArrowDown: at + 1, ArrowUp: at < 0 ? -1 : at - 1, Home: 0, End: -1 }[event.key];
    if (to !== undefined) {
      event.preventDefault();
      all.at(to % all.length)?.focus();
    } else if (event.key === "Escape") {
      event.preventDefault();
      close(true);
    }
  };

  return (
    <>
      <Squircle
        as="button"
        ref={trigger}
        id={id}
        radius={18}
        className={className}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        aria-disabled={disabled}
        onPointerDown={() => (byKeyboard.current = false)}
        onKeyDown={openKey}
        onClick={() => !disabled && setOpen(!open)}
      >
        {children}
      </Squircle>
      {createPortal(
        <AnimatePresence>
          {open && (
            <motion.div
              ref={menu}
              className="menu"
              role="menu"
              aria-labelledby={id}
              style={{ left: place.left, top: place.top, transformOrigin: place.origin }}
              initial={{ opacity: 0, scale: 0.55 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.8, transition: { duration: 0.12 } }}
              transition={{ type: "spring", visualDuration: 0.22, bounce: 0.2, opacity: { duration: 0.12 } }}
              onKeyDown={menuKey}
            >
              <Squircle radius={24} className="menu-panel">
                {items.map((item) => (
                  <Squircle
                    as="button"
                    key={item.label}
                    radius={16}
                    role="menuitem"
                    tabIndex={-1}
                    className="menu-item"
                    onPointerMove={(event: React.PointerEvent<HTMLElement>) =>
                      event.currentTarget !== document.activeElement && event.currentTarget.focus({ preventScroll: true })
                    }
                    onClick={() => {
                      close(true);
                      item.onSelect();
                    }}
                  >
                    {item.icon}
                    {item.label}
                  </Squircle>
                ))}
              </Squircle>
            </motion.div>
          )}
        </AnimatePresence>,
        document.body,
      )}
    </>
  );
}

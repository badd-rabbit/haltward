import { type ComponentPropsWithRef, type CSSProperties, type ElementType, type ReactNode, useCallback, useRef } from "react";
import { squirclePath } from "./squircle-path";

/** Where the system webview cannot draw squircles itself, they are drawn as a path. */
const native = typeof CSS !== "undefined" && !!CSS.supports?.("corner-shape", "squircle");
const RING_GAP = 5;
const RING_WIDTH = 2.5;

type Props<T extends ElementType> = {
  as?: T;
  radius?: number;
  /** Drawn on the shape, below the content and clipped by the corners. */
  under?: ReactNode;
  children?: ReactNode;
} & Omit<ComponentPropsWithRef<T>, "as" | "children">;

/**
 * The only way to get a rounded corner. Set the colour with `--fill`. The focus ring sits outside the shape,
 * so nothing clips it.
 */
export function Squircle<T extends ElementType = "div">({
  as,
  radius = 22,
  under,
  children,
  className = "",
  style,
  ref,
  ...rest
}: Props<T>) {
  const Tag: ElementType = as ?? "div";
  const shape = useRef<HTMLSpanElement>(null);
  const ring = useRef<HTMLSpanElement>(null);

  const attach = useCallback(
    (node: HTMLElement | null) => {
      if (typeof ref === "function") ref(node);
      else if (ref) (ref as { current: HTMLElement | null }).current = node;
      if (!node || native) return;
      const draw = () => {
        const { offsetWidth: w, offsetHeight: h } = node;
        if (!w || !h) return;
        if (shape.current) shape.current.style.clipPath = `path("${squirclePath(w, h, radius)}")`;
        if (ring.current) {
          const [rw, rh, rr] = [w + RING_GAP * 2, h + RING_GAP * 2, radius + RING_GAP];
          const hole = squirclePath(rw, rh, rr - RING_WIDTH, RING_WIDTH);
          ring.current.style.clipPath = `path(evenodd, "${squirclePath(rw, rh, rr)}${hole}")`;
        }
      };
      draw();
      const watcher = new ResizeObserver(draw);
      watcher.observe(node);
      return () => {
        watcher.disconnect();
        if (typeof ref === "function") ref(null);
        else if (ref) (ref as { current: HTMLElement | null }).current = null;
      };
    },
    [radius, ref],
  );

  return (
    <Tag
      {...(Tag === "button" ? { type: "button" } : {})}
      {...rest}
      ref={attach}
      className={`sq ${className}`}
      style={{ "--r": `${radius}px`, ...style } as CSSProperties}
    >
      <span ref={shape} className="sq-shape" aria-hidden="true">
        {under}
      </span>
      <span ref={ring} className="sq-ring" aria-hidden="true" />
      {children}
    </Tag>
  );
}

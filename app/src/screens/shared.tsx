import type { ReactNode } from "react";
import { Bone } from "../ui/Handoff";

export function Empty({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children}
    </div>
  );
}

export function NotRunning({ title }: { title: string }) {
  return (
    <>
      <h1 className="page-title">{title}</h1>
      <Empty title="Haltward is not running">This page fills in when it is. Open Home to turn protection on.</Empty>
    </>
  );
}

/** The same height as a closed row, so nothing jumps. */
export function ListSkeleton() {
  return (
    <div className="list">
      {[62, 48, 70, 55].map((width) => (
        <div key={width} className="row row-head" style={{ alignItems: "center" }}>
          <Bone width={20} height={20} />
          <div style={{ display: "grid", gap: 11 }}>
            <Bone width={`${width}%`} />
            <Bone width={`${width - 22}%`} />
          </div>
          <Bone width={84} />
        </div>
      ))}
    </div>
  );
}

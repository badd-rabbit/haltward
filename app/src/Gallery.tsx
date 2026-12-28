/** Every part of the design system on one page, for development: `npm run dev`, then open /?gallery. */
import { MotionConfig } from "motion/react";
import { useState } from "react";
import { Gate } from "./ui/Gate";
import { Handoff } from "./ui/Handoff";
import { HoldButton } from "./ui/HoldButton";
import { Icon } from "./ui/icons";
import { LiquidButton } from "./ui/LiquidButton";
import { Menu } from "./ui/Menu";
import { Pills } from "./ui/Pills";
import { type Progress, ProgressButton } from "./ui/ProgressButton";
import { Squircle } from "./ui/Squircle";
import { Switch } from "./ui/Switch";
import { ListSkeleton } from "./screens/shared";

export function Gallery() {
  const [on, setOn] = useState(true);
  const [pill, setPill] = useState<"a" | "b" | "c">("a");
  const [ready, setReady] = useState(false);
  const [progress, setProgress] = useState<Progress>({ kind: "idle" });
  const [held, setHeld] = useState(0);
  const run = () => {
    let part = 0;
    const timer = setInterval(() => {
      part += 0.05;
      setProgress(part < 1 ? { kind: "working", label: `${Math.round(part * 100)}%`, part } : { kind: "done", label: "Done" });
      if (part >= 1) clearInterval(timer);
    }, 90);
  };
  return (
    <MotionConfig reducedMotion="user">
      <div className="gallery">
        <section><h2>Squircle</h2><Squircle className="tile" radius={28} /><Squircle className="tile" radius={999} /><Squircle className="tile" radius={8} /></section>
        <section><h2>Gate</h2>{(["shut", "ajar", "open"] as const).map((state) => <div key={state} style={{ width: 130 }}><Gate state={state} /></div>)}</section>
        <section><h2 id="t">Toggle squash</h2><Switch checked={on} onChange={setOn} labelledBy="t" /></section>
        <section><h2>Hold to confirm ({held})</h2><HoldButton action="delete" onConfirm={() => setHeld(held + 1)} /><HoldButton action="restore" tone="plain" onConfirm={() => setHeld(held + 1)} /></section>
        <section><h2>Tap pill glide</h2><Pills kind="choice" label="Demo" value={pill} onChange={setPill} items={[{ id: "a", label: "Everything" }, { id: "b", label: "Handled" }, { id: "c", label: "For you to check" }]} /></section>
        <section><h2>Button progress</h2><ProgressButton progress={progress} onPress={run}>Scan Downloads</ProgressButton><ProgressButton progress={{ kind: "working", label: "Working", part: 0.4 }} onPress={run}>Scan Downloads</ProgressButton><ProgressButton progress={{ kind: "failed", label: "Not updated" }} onPress={run}>Scan Downloads</ProgressButton></section>
        <section><h2>Origin-aware menu</h2><Menu items={[{ label: "Choose a folder", icon: <Icon name="folder" />, onSelect() {} }, { label: "Choose files", icon: <Icon name="file" />, onSelect() {} }]}>Scan something else <Icon name="down" /></Menu></section>
        <section><h2>Liquid button</h2><LiquidButton waiting="Waiting for your password" done="Trusted" onPress={() => new Promise((done) => setTimeout(() => done(true), 1500))}>Trust this website</LiquidButton><LiquidButton waiting="Waiting for your password" done="Trusted" onPress={() => new Promise((done) => setTimeout(() => done(false), 1500))}>Changes their mind</LiquidButton></section>
        <section><h2>Skeleton handoff</h2><Squircle as="button" radius={18} className="button" onClick={() => setReady(!ready)}>Switch</Squircle><div style={{ width: 560 }}><Handoff ready={ready} skeleton={<ListSkeleton />}><p>Content</p></Handoff></div></section>
      </div>
    </MotionConfig>
  );
}

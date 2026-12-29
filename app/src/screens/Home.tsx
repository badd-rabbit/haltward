import { useCallback, useEffect, useRef, useState } from "react";
import { explain, type Place, type ScanResult } from "../bridge";
import { useGuard } from "../guard";
import { Gate } from "../ui/Gate";
import { Bone, Handoff } from "../ui/Handoff";
import { Icon } from "../ui/icons";
import { Menu } from "../ui/Menu";
import { type Progress, ProgressButton } from "../ui/ProgressButton";
import { Squircle } from "../ui/Squircle";
import { fileName, clean, foundLines, mood, scanWords, stateWord, systemOf } from "../words";

/** Kept outside the screen, so a scan goes on while people look elsewhere. */
export function useScan() {
  const { bridge, say } = useGuard();
  const [progress, setProgress] = useState<Progress>({ kind: "idle" });
  const [result, setResult] = useState<ScanResult | null>(null);
  const busy = useRef(false);
  const start = useCallback(
    async (place: Place) => {
      if (busy.current) return;
      busy.current = true;
      setResult(null);
      setProgress({ kind: "working", label: "Getting ready", part: null });
      try {
        const result = await bridge.scan(place, ({ checked, total }) =>
          setProgress({
            kind: "working",
            label: `Checked ${checked.toLocaleString("en")} of ${total.toLocaleString("en")}`,
            part: total ? checked / total : null,
          }),
        );
        setResult(result);
        setProgress(result ? { kind: result.finished ? "done" : "failed", label: result.finished ? "Scan finished" : "Scan stopped" } : { kind: "idle" });
      } catch (error) {
        setProgress({ kind: "failed", label: "Scan did not work" });
        say(explain(error));
      }
      busy.current = false;
    },
    [bridge, say],
  );
  useEffect(() => {
    if (progress.kind !== "done" && progress.kind !== "failed") return;
    const timer = setTimeout(() => setProgress({ kind: "idle" }), 2600);
    return () => clearTimeout(timer);
  }, [progress]);
  return { progress, result, start };
}

type Props = { scan: ReturnType<typeof useScan>; onGuards: () => void; onRepair: () => void };

export function Home({ scan, onGuards, onRepair }: Props) {
  const { bridge, running, status, history } = useGuard();
  const ready = running !== null;
  const now = status
    ? mood(status, history ?? [])
    : { gate: "open" as const, title: "Haltward is not running", text: "Nothing is watching this computer right now.", fix: undefined };
  const working = scan.progress.kind === "working";

  return (
    <>
      <Handoff ready={ready} skeleton={<HomeSkeleton />}>
        <div className="hero">
          <Gate state={now.gate} />
          <div>
            <h1>{now.title}</h1>
            <p>{now.text}</p>
            <div className="actions">
              {!status && (
                <Squircle as="button" radius={18} className="button button-accent" onClick={onRepair}>
                  Turn protection on
                </Squircle>
              )}
              {now.fix === "permission" && systemOf(navigator.userAgent) === "mac" && (
                <Squircle as="button" radius={18} className="button button-accent" onClick={() => bridge.openPrivacySettings()}>
                  Open System Settings
                </Squircle>
              )}
              {now.fix === "guards" && (
                <Squircle as="button" radius={18} className="button button-accent" onClick={onGuards}>
                  Open Guards
                </Squircle>
              )}
              <ProgressButton
                tone={now.fix || !status ? "plain" : "accent"}
                progress={scan.progress}
                onPress={() => scan.start("downloads")}
              >
                Scan Downloads
              </ProgressButton>
              {working ? (
                <Squircle as="button" radius={18} className="button" onClick={() => bridge.stopScan()}>
                  Stop
                </Squircle>
              ) : (
                <Menu
                  items={[
                    { label: "Choose a folder", icon: <Icon name="folder" />, onSelect: () => scan.start("folder") },
                    { label: "Choose files", icon: <Icon name="file" />, onSelect: () => scan.start("file") },
                  ]}
                >
                  Scan something else
                  <Icon name="down" />
                </Menu>
              )}
            </div>
          </div>
        </div>
        {scan.result && <Results result={scan.result} />}
        {status && (
          <section className="found" aria-labelledby="found">
            <h2 id="found">Found on this computer so far</h2>
            <dl>
              {foundLines(status.found).map(([what, count]) => (
                <div key={what}>
                  <dt>{what}</dt>
                  <dd>{count.toLocaleString("en")}</dd>
                </div>
              ))}
            </dl>
          </section>
        )}
        {status && (
          <section aria-label="Guards">
            {status.guards.map((guard) => (
              <div key={guard.name} className="guard-line">
                <strong>{guard.name}</strong>
                <span>
                  {guard.state !== "on" && `${stateWord[guard.state]}. `}
                  {/* The headline above already explains the first problem. */}
                  {guard.state !== "off" && guard.detail !== now.text && clean(guard.detail)}
                </span>
              </div>
            ))}
          </section>
        )}
      </Handoff>
    </>
  );
}

function Results({ result }: { result: ScanResult }) {
  const words = scanWords(result);
  return (
    <section className="results" role="status">
      <h2>{words.title}</h2>
      <p>{words.text}</p>
      {result.findings.length > 0 && (
        <ul className="list">
          {result.findings.map((finding) => (
            <li key={finding.path}>
              <Squircle className="row">
                <div className="row-head">
                  <span className={finding.verdict === "dangerous" ? "threat" : ""}>
                    <Icon name={finding.verdict === "dangerous" ? "stopped" : "noticed"} />
                  </span>
                  <span className="row-main">
                    <span className="row-title">{fileName(finding.path)}</span>
                    <span>{clean(finding.summary)}</span>
                    <span className="subject">{clean(finding.path)}</span>
                  </span>
                </div>
              </Squircle>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function HomeSkeleton() {
  return (
    <>
      <div className="hero">
        <Bone width={150} height={140} radius={44} />
        <div>
          <div className="bones" style={{ height: 48 }}>
            <Bone width="82%" height={30} radius={14} />
          </div>
          <div className="bones" style={{ height: 45 }}>
            <Bone width="95%" />
            <Bone width="60%" />
          </div>
          <div className="bones" style={{ height: 58, alignContent: "end" }}>
            <Bone width={170} height={40} radius={18} />
          </div>
        </div>
      </div>
      <div className="found">
        <div className="bones" style={{ height: 27, marginBottom: 6 }}>
          <Bone width={240} height={16} />
        </div>
        {[0, 1, 2, 3].map((line) => (
          <div key={line} className="bones" style={{ height: 36 }}>
            <Bone width="48%" />
          </div>
        ))}
      </div>
      {[0, 1, 2, 3, 4].map((line) => (
        <div key={line} className="guard-line" style={{ height: 40.5, alignContent: "center", alignItems: "center" }}>
          <Bone width={80} />
          <Bone width="70%" />
        </div>
      ))}
    </>
  );
}

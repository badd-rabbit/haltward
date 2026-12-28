/** Shows one of several labels without the control changing size. */
export function Labels({ all, now }: { all: string[]; now: string }) {
  return (
    <span className="labels">
      {[...new Set([...all, now])].map((label) => (
        <span key={label} data-shown={label === now} aria-hidden={label !== now}>
          {label}
        </span>
      ))}
    </span>
  );
}

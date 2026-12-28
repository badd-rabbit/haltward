const paths = {
  home: "M3.5 9.2L10 3.8l6.5 5.4V16H12v-4H8v4H3.5z",
  activity: "M3 10.5h3l2.2-5.5 3.6 10 2.2-4.5h3",
  quarantine: "M5 9h10v7.5H5zM7 9V6.8a3 3 0 0 1 6 0V9M10 12v1.8",
  guards: "M5.5 3.5v13M14.5 3.5v13M3 10h14",
  settings: "M3 6h8M15 6h2M3 14h2M9 14h8M13 4.2v3.6M7 12.2v3.6",
  quarantined: "M5 9h10v7.5H5zM7 9V6.8a3 3 0 0 1 6 0V9M10 12v1.8",
  stopped: "M7 3.5h6L16.5 7v6L13 16.5H7L3.5 13V7zM7 10h6",
  noticed: "M10 3.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8.2 8a1.9 1.9 0 1 1 2.7 1.9c-.6.3-.9.7-.9 1.3M10 13.7v.1",
  failed: "M10 3.8L17 16H3zM10 8.5v3.4M10 13.9v.1",
  file: "M5.5 3.5h5.5l3.5 3.5v9.5h-9zM11 3.5V7h3.5",
  folder: "M3 5.5h4.5l1.5 2h8v8H3z",
  copy: "M7.5 7.5h8v8h-8zM12.5 7.5v-3h-8v8h3",
  more: "M5 10v.1M10 10v.1M15 10v.1",
  down: "M6 8.2l4 4 4-4",
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className={`icon icon-${name}`} viewBox="0 0 20 20" aria-hidden="true">
      <path d={paths[name]} />
    </svg>
  );
}

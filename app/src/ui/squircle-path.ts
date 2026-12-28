/** An SVG path with superellipse corners (exponent 4), the same shape as CSS `corner-shape: squircle`. */
export function squirclePath(width: number, height: number, radius: number, inset = 0): string {
  const w = width - inset * 2;
  const h = height - inset * 2;
  if (w <= 0 || h <= 0) return "";
  const r = Math.max(0, Math.min(radius, w / 2, h / 2));
  const steps = 12;
  const points: string[] = [];
  const corner = (cx: number, cy: number, sx: number, sy: number, back: boolean) => {
    for (let i = 0; i <= steps; i++) {
      const angle = ((back ? steps - i : i) / steps) * (Math.PI / 2);
      const x = cx + sx * r * Math.sqrt(Math.max(0, Math.cos(angle)));
      const y = cy + sy * r * Math.sqrt(Math.max(0, Math.sin(angle)));
      points.push(`${(x + inset).toFixed(2)} ${(y + inset).toFixed(2)}`);
    }
  };
  corner(w - r, r, 1, -1, true);
  corner(w - r, h - r, 1, 1, false);
  corner(r, h - r, -1, 1, true);
  corner(r, r, -1, -1, false);
  return `M${points.join("L")}Z`;
}

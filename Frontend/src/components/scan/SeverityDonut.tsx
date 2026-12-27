import type { CSSProperties } from "react";
import type { SeverityKey, SeveritySlice } from "@/lib/scan-summary";

export const ARC_COLOR: Record<SeverityKey, string> = {
  critical: "#ef4444",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#60a5fa",
  info: "#a3a3a3",
};

const LEGEND_DOT: Record<SeverityKey, string> = {
  critical: "bg-red-500",
  high: "bg-orange-400",
  medium: "bg-amber-400",
  low: "bg-blue-400",
  info: "bg-neutral-400",
};

const RADIUS = 52;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

interface SeverityDonutProps {
  slices: SeveritySlice[];
  /** Center total — usually all findings across severities. */
  total: number;
}

export function SeverityDonut({ slices, total }: SeverityDonutProps) {
  const drawn = slices.filter((slice) => slice.count > 0);
  const gap = drawn.length > 1 ? 3 : 0;
  const ringTotal = drawn.reduce((sum, slice) => sum + slice.count, 0) || total;

  const spans = drawn.map((slice) => (ringTotal > 0 ? (slice.count / ringTotal) * CIRCUMFERENCE : 0));
  const arcs = drawn.map((slice, index) => ({
    key: slice.key,
    offset: spans.slice(0, index).reduce((sum, span) => sum + span, 0),
    length: Math.max(spans[index] - gap, 1),
  }));

  return (
    <div className="flex h-full min-h-[16rem] flex-col">
      <div className="relative flex h-[60%] min-h-0 w-full items-center justify-center">
        <div className="relative aspect-square h-full max-w-full">
          <svg viewBox="0 0 132 132" className="h-full w-full -rotate-90">
            <circle cx="66" cy="66" r={RADIUS} fill="none" stroke="#262626" strokeWidth="14" />
            {arcs.map((arc, index) => (
              <circle
                key={arc.key}
                cx="66"
                cy="66"
                r={RADIUS}
                fill="none"
                stroke={ARC_COLOR[arc.key]}
                strokeWidth="14"
                strokeDasharray={`${arc.length} ${CIRCUMFERENCE}`}
                strokeDashoffset={-arc.offset}
                className="arc-draw"
                style={
                  {
                    "--arc-len": `${arc.length}px`,
                    "--arc-gap": `${CIRCUMFERENCE}px`,
                    animationDelay: `${index * 120}ms`,
                  } as CSSProperties
                }
              />
            ))}
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="text-3xl text-white tabular-nums leading-none">{total}</span>
            <span className="text-[10px] uppercase tracking-wider text-neutral-500 mt-1.5">
              {total === 1 ? "Finding" : "Findings"}
            </span>
          </div>
        </div>
      </div>

      <ul className="mt-4 flex min-h-0 flex-1 flex-col justify-evenly border-t border-neutral-800 pt-3">
        {slices.map((slice) => (
          <li key={slice.key} className="flex items-center gap-2.5 text-xs">
            <span className={`h-2 w-2 flex-shrink-0 rounded-full ${LEGEND_DOT[slice.key]}`} />
            <span className="text-neutral-300 flex-1 truncate">{slice.label}</span>
            <span className="text-white tabular-nums">{slice.count}</span>
            <span className="w-10 text-right text-neutral-500 tabular-nums">
              {total > 0 ? `${slice.pctOfTotal}%` : "—"}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

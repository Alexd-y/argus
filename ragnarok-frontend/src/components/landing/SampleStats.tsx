"use client";

import { useRef } from "react";
import NumberFlow from "@number-flow/react";
import { useInView } from "@/components/landing/motion-hooks";

export interface SampleStat {
  label: string;
  value: number;
  color: string;
}

/** Severity counts that roll up from zero the first time they scroll into view. */
export function SampleStats({ stats }: { stats: SampleStat[] }) {
  const ref = useRef<HTMLDListElement>(null);
  const inView = useInView(ref, { once: true });

  return (
    <dl ref={ref} className="grid grid-cols-2 sm:grid-cols-4 gap-px bg-neutral-800 border border-neutral-800 rounded-sm overflow-hidden">
      {stats.map((stat) => (
        <div key={stat.label} className="bg-neutral-950 px-4 py-3">
          <dt className="text-[10px] uppercase tracking-wider text-neutral-500">{stat.label}</dt>
          <dd className="font-sans text-2xl font-semibold tabular-nums" style={{ color: stat.color }}>
            <NumberFlow value={inView ? stat.value : 0} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

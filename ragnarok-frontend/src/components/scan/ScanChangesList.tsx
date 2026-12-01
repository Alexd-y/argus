import type { ActiveFindingChange, FindingChangeEntry } from "@/lib/scan-diff";

export const CHANGE_LABEL: Record<ActiveFindingChange, string> = {
  fixed: "Fixed",
  regression: "New",
  worsened: "Worse",
};

export const CHANGE_PILL: Record<ActiveFindingChange, string> = {
  fixed: "border-emerald-500/40 text-emerald-400 bg-emerald-500/10",
  regression: "border-red-500/40 text-red-400 bg-red-500/10",
  worsened: "border-amber-500/40 text-amber-400 bg-amber-500/10",
};

const CHANGE_MARK: Record<ActiveFindingChange, string> = {
  fixed: "bg-emerald-500",
  regression: "bg-red-500",
  worsened: "bg-amber-400",
};

interface ScanChangesListProps {
  changes: FindingChangeEntry[];
  anchor: string;
}

export function ScanChangesList({ changes, anchor }: ScanChangesListProps) {
  if (changes.length === 0) {
    return <p className="text-xs text-neutral-500">Nothing changed since the previous scan.</p>;
  }

  return (
    <div className="space-y-2.5">
      <ul className="space-y-px bg-neutral-800">
        {changes.map((entry) => (
          <li key={entry.findingId} className="flex items-center gap-2.5 bg-neutral-900 py-1.5">
            <span className="flex h-5 w-5 flex-shrink-0 items-center justify-center border border-neutral-800 rounded-sm">
              <span className={`h-1.5 w-1.5 rounded-full ${CHANGE_MARK[entry.change]}`} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-xs text-white">{entry.name}</span>
              <span className="block truncate text-[10px] text-neutral-500">{entry.group}</span>
            </span>
            <span
              className={`flex-shrink-0 border px-1.5 py-0.5 text-[9px] uppercase tracking-wider rounded-sm ${CHANGE_PILL[entry.change]}`}
            >
              {CHANGE_LABEL[entry.change]}
            </span>
          </li>
        ))}
      </ul>
      <a
        href={`#${anchor}`}
        className="inline-flex items-center gap-1.5 text-[11px] text-brand-text hover:text-[#b875f8]"
      >
        View all findings
        <span aria-hidden="true">→</span>
      </a>
    </div>
  );
}

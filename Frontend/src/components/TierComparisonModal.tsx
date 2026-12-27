"use client";

import { useEffect, useRef } from "react";
import type { ScanTier } from "@/lib/scan-tiers";
import { SCAN_TIERS } from "@/lib/scan-tiers";
import { TierComparisonTable } from "@/components/TierComparisonTable";

interface TierComparisonModalProps {
  open: boolean;
  selected: ScanTier;
  onSelect: (tier: ScanTier) => void;
  onClose: () => void;
}

export function TierComparisonModal({
  open,
  selected,
  onSelect,
  onClose,
}: TierComparisonModalProps) {
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    closeRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKeyDown);
    const { overflow } = document.body.style;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = overflow;
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[200] flex items-end sm:items-center justify-center bg-black/80 p-0 sm:p-6"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Compare scan levels"
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[92vh] w-full max-w-3xl flex-col overflow-hidden rounded-t sm:rounded border border-neutral-800 bg-neutral-900 font-mono shadow-2xl"
      >
        <div className="flex items-start justify-between gap-4 border-b border-neutral-800 px-4 sm:px-5 py-4">
          <div>
            <h2 className="text-white text-sm mb-2">Compare scan levels</h2>
            <p className="text-[11px] text-neutral-500 leading-relaxed">
              Every level runs the same automated external scan. What changes is the scope, how much of
              the result is unlocked, and how often the target is rescanned. You always scan first —
              paid levels bill only when you unlock the program.
            </p>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="Close comparison"
            className="cursor-pointer rounded-sm border border-neutral-700 px-2 py-1 text-xs text-neutral-400 hover:border-[#A655F7]/50 hover:text-white"
          >
            ✕
          </button>
        </div>

        <div className="overflow-y-auto overflow-x-auto">
          <TierComparisonTable highlight={selected} stickyHeader />
        </div>

        <div className="border-t border-neutral-800 px-4 sm:px-5 py-3">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            {SCAN_TIERS.map((tier) => (
              <button
                key={tier.id}
                type="button"
                onClick={() => {
                  onSelect(tier.id);
                  onClose();
                }}
                className={`cursor-pointer rounded-sm px-3 py-2 text-xs transition-colors ${
                  selected === tier.id
                    ? "bg-brand-fill text-white hover:bg-brand-fill-hover"
                    : "border border-neutral-700 text-neutral-300 hover:border-[#A655F7]/50 hover:text-white"
                }`}
              >
                {selected === tier.id ? `Keep ${tier.name}` : `Choose ${tier.name}`}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

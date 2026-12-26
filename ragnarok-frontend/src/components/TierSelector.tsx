"use client";

import { useRef, useState, type KeyboardEvent } from "react";
import type { ScanTier } from "@/lib/scan-tiers";
import { SCAN_TIERS } from "@/lib/scan-tiers";
import { TierComparisonModal } from "@/components/TierComparisonModal";

interface TierSelectorProps {
  selected: ScanTier;
  onSelect: (tier: ScanTier) => void;
}

export function TierSelector({ selected, onSelect }: TierSelectorProps) {
  const [comparing, setComparing] = useState(false);
  const groupRef = useRef<HTMLDivElement>(null);

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const step = e.key === "ArrowDown" || e.key === "ArrowRight" ? 1 : e.key === "ArrowUp" || e.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const next = (index + step + SCAN_TIERS.length) % SCAN_TIERS.length;
    onSelect(SCAN_TIERS[next].id);
    groupRef.current?.querySelectorAll<HTMLButtonElement>('[role="radio"]')[next]?.focus();
  };

  return (
    <div className="mb-5">
      <div className="mb-4 flex items-baseline justify-between gap-3">
        <p id="tier-selector-label" className="text-xs text-neutral-400 uppercase tracking-wider">
          Choose scan level
        </p>
        <button
          type="button"
          onClick={() => setComparing(true)}
          className="cursor-pointer text-[11px] text-brand-text underline underline-offset-2 hover:text-white"
        >
          Help me choose
        </button>
      </div>
      <div ref={groupRef} role="radiogroup" aria-labelledby="tier-selector-label" className="grid grid-cols-1 gap-2">
        {SCAN_TIERS.map((tier, index) => {
          const isSelected = selected === tier.id;
          return (
            <button
              key={tier.id}
              type="button"
              role="radio"
              aria-checked={isSelected}
              tabIndex={isSelected ? 0 : -1}
              onKeyDown={(e) => handleKeyDown(e, index)}
              onClick={() => onSelect(tier.id)}
              className={`relative cursor-pointer text-left border rounded-sm overflow-hidden transition-all ${
                isSelected
                  ? "border-[#A655F7] bg-[#A655F7]/10"
                  : "border-neutral-700 bg-neutral-950 hover:border-neutral-600 hover:bg-neutral-900"
              }`}
            >
              {tier.popular && (
                <div className="bg-brand-fill text-white text-[9px] uppercase tracking-wider text-center py-1 font-medium">
                  Most popular
                </div>
              )}
              <div className="px-3 py-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-1">
                      <div
                        aria-hidden
                        className={`h-3.5 w-3.5 rounded-full border flex-shrink-0 ${
                          isSelected ? "border-[#A655F7] bg-[#A655F7]" : "border-neutral-600"
                        }`}
                      >
                        {isSelected && (
                          <div className="h-full w-full rounded-full border-2 border-neutral-950" />
                        )}
                      </div>
                      <span className="text-white font-medium text-sm">{tier.name}</span>
                    </div>
                    <p className="text-[11px] text-neutral-400 leading-relaxed pl-5">{tier.description}</p>
                    {tier.id !== "free" && (
                      <p className="text-[10px] text-neutral-400 mt-1.5 pl-5">
                        Scan first — {tier.priceLabel} only when you unlock
                      </p>
                    )}
                  </div>
                  <div className="flex-shrink-0 pt-0.5 text-right">
                    <span
                      className={`text-sm font-medium ${
                        tier.priceCents === null ? "text-emerald-400" : "text-white"
                      }`}
                    >
                      {tier.priceCents === null ? tier.priceLabel : "Scan first"}
                    </span>
                    {tier.priceCents !== null && (
                      <div className="text-[10px] text-neutral-400 mt-0.5">{tier.priceLabel}</div>
                    )}
                  </div>
                </div>
              </div>
            </button>
          );
        })}
      </div>

      <TierComparisonModal
        open={comparing}
        selected={selected}
        onSelect={onSelect}
        onClose={() => setComparing(false)}
      />
    </div>
  );
}

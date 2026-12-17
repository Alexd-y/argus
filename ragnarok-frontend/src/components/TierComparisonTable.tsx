import { Fragment } from "react";
import type { ComparisonValue, ScanTier } from "@/lib/scan-tiers";
import { SCAN_TIERS, TIER_COMPARISON } from "@/lib/scan-tiers";

function Cell({ value, highlight }: { value: ComparisonValue; highlight: boolean }) {
  if (value === true) {
    return (
      <>
        <span aria-hidden className="text-base font-bold leading-none text-emerald-400">✓</span>
        <span className="sr-only">Included</span>
      </>
    );
  }
  if (value === false) {
    return (
      <>
        <span aria-hidden className="text-base leading-none text-neutral-500">—</span>
        <span className="sr-only">Not included</span>
      </>
    );
  }
  return (
    <span className={highlight ? "text-[#E3CAFE]" : "text-neutral-400"}>{value}</span>
  );
}

export function TierComparisonTable({
  highlight,
  stickyHeader = false,
}: {
  highlight?: ScanTier;
  stickyHeader?: boolean;
}) {
  return (
    <table className="w-full min-w-[560px] border-collapse text-left">
      <thead className={stickyHeader ? "sticky top-0 z-10 bg-neutral-900" : "bg-neutral-900"}>
        <tr className="border-b border-neutral-800">
          <th scope="col" className="w-[34%] px-4 sm:px-5 py-3 text-[10px] uppercase tracking-wider text-neutral-400 font-normal">
            Feature
          </th>
          {SCAN_TIERS.map((tier) => (
            <th
              key={tier.id}
              scope="col"
              className={`px-3 py-3 align-top ${highlight === tier.id ? "bg-[#A655F7]/10" : ""}`}
            >
              <div className="text-white text-xs font-medium">{tier.name}</div>
              <div
                className={`text-[11px] mt-1 ${
                  tier.priceCents === null ? "text-emerald-400" : "text-neutral-300"
                }`}
              >
                {tier.priceLabel}
              </div>
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {TIER_COMPARISON.map((group) => (
          <Fragment key={group.title}>
            <tr className="bg-neutral-950/60">
              <th
                scope="colgroup"
                colSpan={SCAN_TIERS.length + 1}
                className="px-4 sm:px-5 py-2 text-[10px] uppercase tracking-wider text-neutral-400 font-normal border-y border-neutral-800"
              >
                {group.title}
              </th>
            </tr>
            {group.rows.map((row) => (
              <tr key={row.label} className="border-b border-neutral-800/60">
                <th scope="row" className="px-4 sm:px-5 py-2.5 align-top font-normal">
                  <div className="text-[11px] text-neutral-300">{row.label}</div>
                  {row.hint && <div className="text-[10px] text-neutral-400 mt-0.5">{row.hint}</div>}
                </th>
                {SCAN_TIERS.map((tier) => (
                  <td
                    key={tier.id}
                    className={`px-3 py-2.5 align-top text-[11px] leading-relaxed ${
                      highlight === tier.id ? "bg-[#A655F7]/10" : ""
                    }`}
                  >
                    <Cell value={row.values[tier.id]} highlight={highlight === tier.id} />
                  </td>
                ))}
              </tr>
            ))}
          </Fragment>
        ))}
      </tbody>
    </table>
  );
}

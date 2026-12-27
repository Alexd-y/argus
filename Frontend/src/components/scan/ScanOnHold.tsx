import type { ScanData } from "@/lib/scan-types";
import { ButtonLink } from "@/components/ui/Button";
import { getTierConfig } from "@/lib/scan-tiers";

/** Temporary stand-in for the progress/report views; see `HOLD_SCAN_RESULTS`. */
export function ScanOnHold({ scan }: { scan: ScanData }) {
  const tier = getTierConfig(scan.tier);

  return (
    <div className="max-w-xl mx-auto border border-neutral-800 bg-neutral-900 rounded-sm">
      <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <div className="h-2 w-2 rounded-full bg-amber-400 pulse-glow" />
          <span className="text-white truncate">{scan.target}</span>
        </div>
        <span className="text-xs text-neutral-600">running</span>
      </div>
      <div className="p-5 space-y-4">
        <div className="text-center">
          <div className="inline-flex items-center gap-2 text-amber-400 mb-2">
            <div className="h-3 w-3 rounded-full bg-amber-400 pulse-glow glow-amber" />
            <span className="font-medium">Scan in Progress</span>
          </div>
          <p className="text-xs text-neutral-500 mb-1">
            Target: <span className="text-neutral-300">{scan.target}</span>
          </p>
          <p className="text-xs text-neutral-500 mb-1">
            Tier: <span className="text-neutral-300">{tier.name}</span>
          </p>
          <p className="text-xs text-neutral-500">
            Contact email on file: <span className="text-neutral-300">{scan.email}</span>
          </p>
        </div>

        <p className="text-xs text-neutral-400 text-center">
          Your scan request has been received and is being processed. You can safely close this page.
        </p>

        <ButtonLink href="/start" variant="secondary" className="w-full">
          Start another scan
        </ButtonLink>
      </div>
    </div>
  );
}

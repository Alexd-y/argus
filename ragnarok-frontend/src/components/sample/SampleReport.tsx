"use client";

import { useMemo, useState } from "react";
import { ScanSuccess } from "@/components/scan/ScanSuccess";
import { compareScanResults } from "@/lib/scan-diff";
import { SAMPLE_SCAN_AFTER, SAMPLE_SCAN_BEFORE } from "@/components/sample/sample-scans";

const RETEST_DELAY_MS = 1500;

type SamplePhase = "before" | "retesting" | "after";

export function SampleReport() {
  const [phase, setPhase] = useState<SamplePhase>("before");

  const retested = phase === "after";
  const scan = retested ? SAMPLE_SCAN_AFTER : SAMPLE_SCAN_BEFORE;

  const comparison = useMemo(() => {
    if (!retested || !SAMPLE_SCAN_BEFORE.results || !SAMPLE_SCAN_AFTER.results) return undefined;
    return {
      diff: compareScanResults(SAMPLE_SCAN_BEFORE.results, SAMPLE_SCAN_AFTER.results),
      previousCompletedAt: SAMPLE_SCAN_BEFORE.completedAt,
    };
  }, [retested]);

  const handleRetest = () => {
    setPhase("retesting");
    window.setTimeout(() => setPhase("after"), RETEST_DELAY_MS);
  };

  return (
    <ScanSuccess
      key={retested ? "after" : "before"}
      scan={scan}
      sample
      comparison={comparison}
      onSampleRetest={retested ? undefined : handleRetest}
      sampleRetesting={phase === "retesting"}
    />
  );
}

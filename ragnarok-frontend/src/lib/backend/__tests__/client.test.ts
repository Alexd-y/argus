import { describe, expect, it } from "vitest";

import { tierToReportTier } from "@/lib/backend/client";

describe("tierToReportTier", () => {
  it("maps customer tiers to backend report tiers", () => {
    expect(tierToReportTier("free")).toBe("midgard");
    expect(tierToReportTier("standard")).toBe("asgard");
    expect(tierToReportTier("premium")).toBe("valhalla");
  });
});

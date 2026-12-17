import { describe, expect, it } from "vitest";

import { isFindingsPayload, payloadCoversTarget } from "@/lib/live-findings";
import type { DemoFindingsPayload } from "@/lib/live-findings";

function canonicalFinding(hostname: string, id = "f1") {
  return {
    id,
    ragnarok: { title: "Weak TLS configuration", severity: "high" },
    source: { id: "nuclei", name: "Active scan" },
    target: { hostname },
  };
}

function payload(...hosts: string[]): DemoFindingsPayload {
  return { findings: hosts.map((h, i) => canonicalFinding(h, `f${i}`)) } as unknown as DemoFindingsPayload;
}

describe("isFindingsPayload", () => {
  it("accepts an object whose findings are all canonical", () => {
    expect(isFindingsPayload({ findings: [canonicalFinding("svalbard.ca")] })).toBe(true);
  });

  it("rejects non-objects and a missing findings array", () => {
    expect(isFindingsPayload(null)).toBe(false);
    expect(isFindingsPayload("nope")).toBe(false);
    expect(isFindingsPayload({})).toBe(false);
    expect(isFindingsPayload({ findings: "x" })).toBe(false);
  });

  it("rejects a payload when any finding is missing a required field", () => {
    const broken = { findings: [{ id: "f1", ragnarok: { title: "t", severity: "high" } }] }; // no source
    expect(isFindingsPayload(broken)).toBe(false);
  });
});

describe("payloadCoversTarget", () => {
  it("matches the apex host", () => {
    expect(payloadCoversTarget(payload("svalbard.ca"), "svalbard.ca")).toBe(true);
  });

  it("matches a subdomain of the target", () => {
    expect(payloadCoversTarget(payload("api.svalbard.ca"), "svalbard.ca")).toBe(true);
  });

  it("normalizes protocol, path and www from the target", () => {
    expect(payloadCoversTarget(payload("svalbard.ca"), "https://www.svalbard.ca/scan")).toBe(true);
  });

  it("does not match an unrelated host", () => {
    expect(payloadCoversTarget(payload("evil.example"), "svalbard.ca")).toBe(false);
  });

  it("returns false when no finding carries a matching host", () => {
    expect(payloadCoversTarget(payload("other.org", "evil.example"), "svalbard.ca")).toBe(false);
  });
});

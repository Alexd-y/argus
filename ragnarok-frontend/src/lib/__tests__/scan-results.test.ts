import { describe, expect, it } from "vitest";

import {
  accessForPriority,
  midgardWriteupId,
  summarizeLeaks,
  withLeakAccess,
  withTierAccess,
  type CredentialLeak,
  type Finding,
  type LeakSeed,
} from "@/lib/scan-results";

// A credential-dump seed (carries an identity + a redacted secret).
const credentialSeed: LeakSeed = {
  id: "leak-cred",
  identity: "alice@svalbard.ca",
  identityKind: "email",
  source: "Acme Breach 2023",
  breachedAt: "2023-04-01",
  exposed: ["password", "email"],
  secretKind: "plaintext",
  algorithm: null,
  secret: "pa••••rd",
  notes: null,
  severity: null,
};

// A dark-web *mention* seed (no identity, no secret — its substance is `notes`).
const mentionSeed: LeakSeed = {
  id: "leak-mention",
  identity: null,
  identityKind: "domain",
  source: "paste.example",
  breachedAt: "",
  exposed: [],
  secretKind: null,
  algorithm: null,
  secret: null,
  notes: "svalbard.ca referenced in a credential-stuffing paste",
  severity: "low",
};

describe("withLeakAccess — dark-web paywall projection", () => {
  it("premium unlocks every field, including mention notes/severity and the redacted secret", () => {
    const [cred, mention] = withLeakAccess([credentialSeed, mentionSeed], "premium");

    expect(cred.access).toBe("full");
    expect(cred.secret).toBe("pa••••rd");
    expect(cred.secretKind).toBe("plaintext");
    expect(cred.source).toBe("Acme Breach 2023");

    expect(mention.access).toBe("full");
    expect(mention.notes).toBe("svalbard.ca referenced in a credential-stuffing paste");
    expect(mention.severity).toBe("low");
  });

  it("standard shows dark-web context (source/dates/notes/severity) but gates the credential secret", () => {
    const [cred, mention] = withLeakAccess([credentialSeed, mentionSeed], "standard");

    expect(cred.access).toBe("summary");
    // The secret itself is always gated below premium.
    expect(cred.secret).toBe("");
    expect(cred.secretKind).toBeNull();
    expect(cred.algorithm).toBeNull();
    // But the breach context remains visible.
    expect(cred.source).toBe("Acme Breach 2023");
    expect(cred.exposed).toEqual(["password", "email"]);

    // A mention's paid substance (its notes) stays visible at standard.
    expect(mention.access).toBe("summary");
    expect(mention.notes).toBe("svalbard.ca referenced in a credential-stuffing paste");
    expect(mention.severity).toBe("low");
  });

  it("free (locked) clears EVERY paid field — including mention notes/severity and breachedAt", () => {
    const [cred, mention] = withLeakAccess([credentialSeed, mentionSeed], "free");

    // Credential dump: only a masked identity + the existence of a signal survive.
    expect(cred.access).toBe("locked");
    expect(cred.source).toBe("");
    expect(cred.breachedAt).toBe("");
    expect(cred.exposed).toEqual([]);
    expect(cred.secret).toBeNull();
    expect(cred.secretKind).toBeNull();
    expect(cred.algorithm).toBeNull();
    expect(cred.notes).toBeNull();
    expect(cred.severity).toBeNull();
    // Identity is masked, never cleartext.
    expect(cred.identity).not.toBe("alice@svalbard.ca");
    expect(cred.identity).toMatch(/^al/);
    expect(cred.identity).toContain("•");
    expect(cred.identity).toContain("@svalbard.ca");

    // Mention: notes/severity are the paid content — they MUST be gone at free.
    expect(mention.access).toBe("locked");
    expect(mention.identity).toBeNull();
    expect(mention.notes).toBeNull();
    expect(mention.severity).toBeNull();
    expect(mention.source).toBe("");
  });

  it("locked projection never leaks a future seed field (built from an allowlist, not a spread)", () => {
    // A seed that smuggles an extra, unmodelled property. The locked projection
    // is built from an explicit allowlist, so the extra key must not survive.
    const sneaky = { ...credentialSeed, leakedExtra: "SECRET-TOKEN" } as unknown as LeakSeed;
    const [locked] = withLeakAccess([sneaky], "free");
    expect((locked as unknown as Record<string, unknown>).leakedExtra).toBeUndefined();
  });
});

describe("summarizeLeaks", () => {
  it("counts accounts, unique sources, and secret kinds", () => {
    const leaks: CredentialLeak[] = [
      { ...credentialSeed, access: "full" },
      { ...credentialSeed, id: "x2", source: "Acme Breach 2023", secretKind: "hash", access: "full" },
      { ...mentionSeed, access: "full" },
    ];
    const summary = summarizeLeaks(leaks);
    expect(summary.accounts).toBe(3);
    // "Acme Breach 2023" (×2) + "paste.example" → 2 unique non-empty sources.
    expect(summary.sources).toBe(2);
    expect(summary.plaintext).toBe(1);
    expect(summary.hashed).toBe(1);
  });
});

describe("accessForPriority — per-finding tier gating", () => {
  it("premium unlocks full detail for every priority", () => {
    expect(accessForPriority("premium", "optional", "f1", null)).toBe("full");
    expect(accessForPriority("premium", "critical", "f1", null)).toBe("full");
  });

  it("standard shows basic detail only for critical/important findings", () => {
    expect(accessForPriority("standard", "critical", "f1", null)).toBe("basic");
    expect(accessForPriority("standard", "important", "f1", null)).toBe("basic");
    expect(accessForPriority("standard", "medium", "f1", null)).toBe("title");
    expect(accessForPriority("standard", "optional", "f1", null)).toBe("title");
  });

  it("free unlocks exactly one write-up (the midgard sample) and titles for the rest", () => {
    expect(accessForPriority("free", "critical", "writeup-1", "writeup-1")).toBe("basic");
    expect(accessForPriority("free", "critical", "other", "writeup-1")).toBe("title");
    expect(accessForPriority("free", "critical", "f1", null)).toBe("title");
  });
});

describe("withTierAccess", () => {
  const baseFinding: Finding = {
    id: "f1",
    groupId: "g1",
    group: "Transport",
    name: "Weak TLS",
    status: "fail",
    priority: "critical",
    headline: "TLS 1.0 is enabled",
    explanation: "Detailed explanation of the weakness.",
    evidence: "testssl line proving TLS 1.0",
    remediation: "Disable TLS 1.0.",
    detailLevel: "full",
    access: "full",
    probe: {
      port: 443,
      templatePath: "/p",
      templateId: "t",
      matcher: "m",
      matchedAt: "svalbard.ca",
      ipAddress: "1.2.3.4",
      tags: ["tls"],
      extractedResults: ["x"],
    },
    riskScore: 7,
  };

  it("title access strips write-up fields and drops the probe", () => {
    const [titled] = withTierAccess([{ ...baseFinding, priority: "optional" }], "standard", null);
    expect(titled.access).toBe("title");
    expect(titled.explanation).toBe("");
    expect(titled.evidence).toBe("");
    expect(titled.remediation).toBe("");
    expect(titled.probe).toBeUndefined();
    expect(titled.detailLevel).toBe("summary");
  });

  it("full access (premium) keeps evidence, remediation and the probe", () => {
    const [full] = withTierAccess([baseFinding], "premium", null);
    expect(full.access).toBe("full");
    expect(full.evidence).toBe("testssl line proving TLS 1.0");
    expect(full.remediation).toBe("Disable TLS 1.0.");
    expect(full.probe).toBeDefined();
  });
});

describe("midgardWriteupId", () => {
  it("prefers the highest-priority failed finding", () => {
    const id = midgardWriteupId([
      { id: "low", status: "fail", priority: "optional" },
      { id: "crit", status: "fail", priority: "critical" },
      { id: "passing", status: "pass", priority: "critical" },
    ]);
    expect(id).toBe("crit");
  });

  it("falls back to the whole pool when nothing failed, and null when empty", () => {
    expect(
      midgardWriteupId([{ id: "only", status: "pass", priority: "medium" }]),
    ).toBe("only");
    expect(midgardWriteupId([])).toBeNull();
  });
});

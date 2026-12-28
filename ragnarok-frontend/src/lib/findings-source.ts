import { normalizeHostname } from "./domain-verification";
import { isFindingsPayload, payloadCoversTarget, type DemoFindingsPayload } from "./live-findings";

const DEFAULT_FINDINGS_MAP: Record<string, string> = {
  "alleksy.com":
    "https://raw.githubusercontent.com/swe/jsoncsvdata/refs/heads/master/ragnarok_findings_demo.json",
};

const FETCH_TIMEOUT_MS = 15_000;
const CACHE_TTL_MS = 60_000;

export type FindingsOutcome =
  | { kind: "published"; payload: DemoFindingsPayload }
  | { kind: "unpublished" }
  | { kind: "unavailable"; reason: string };

const globalForFindings = globalThis as unknown as {
  findingsCache?: Map<string, { fetchedAt: number; outcome: FindingsOutcome }>;
};

function findingsCache() {
  if (!globalForFindings.findingsCache) globalForFindings.findingsCache = new Map();
  return globalForFindings.findingsCache;
}

function findingsMap(): Record<string, string> {
  const raw = process.env.RAGNAROK_FINDINGS_MAP?.trim();
  if (!raw) return DEFAULT_FINDINGS_MAP;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("not an object");
    const entries = Object.entries(parsed as Record<string, unknown>).filter(
      (entry): entry is [string, string] => typeof entry[1] === "string" && entry[1].startsWith("https://")
    );
    return Object.fromEntries(entries.map(([host, url]) => [normalizeHostname(host), url]));
  } catch (error) {
    console.error("[ragnarok] RAGNAROK_FINDINGS_MAP is not valid JSON; no targets are published.", error);
    return {};
  }
}

/** Resolves the published artifact URL for a hostname, or null when none is configured. */
export function resolveFindingsUrl(target: string): string | null {
  const host = normalizeHostname(target);
  if (!host) return null;

  const mapped = findingsMap()[host];
  if (mapped) return mapped;

  const template = process.env.RAGNAROK_FINDINGS_URL_TEMPLATE?.trim();
  if (template?.startsWith("https://") && template.includes("{host}")) {
    return template.replaceAll("{host}", encodeURIComponent(host));
  }
  return null;
}

async function fetchArtifact(url: string): Promise<FindingsOutcome> {
  const cached = findingsCache().get(url);
  if (cached && Date.now() - cached.fetchedAt < CACHE_TTL_MS) return cached.outcome;

  const headers: Record<string, string> = { Accept: "application/json" };
  const token = process.env.RAGNAROK_FINDINGS_TOKEN?.trim();
  if (token) headers.Authorization = `Bearer ${token}`;

  let outcome: FindingsOutcome;
  try {
    const response = await fetch(url, {
      cache: "no-store",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers,
    });
    if (response.status === 404) {
      outcome = { kind: "unpublished" };
    } else if (!response.ok) {
      outcome = { kind: "unavailable", reason: `Findings source returned ${response.status}` };
    } else {
      const payload: unknown = await response.json();
      outcome = isFindingsPayload(payload)
        ? { kind: "published", payload }
        : { kind: "unavailable", reason: "Findings source returned an unexpected payload" };
    }
  } catch (error) {
    return { kind: "unavailable", reason: error instanceof Error ? error.message : "Findings fetch failed" };
  }

  findingsCache().set(url, { fetchedAt: Date.now(), outcome });
  return outcome;
}

/** Loads the published findings for a target. Never substitutes another host's artifact. */
export async function loadPublishedFindings(target: string): Promise<FindingsOutcome> {
  const url = resolveFindingsUrl(target);
  if (!url) return { kind: "unpublished" };

  const outcome = await fetchArtifact(url);
  if (outcome.kind === "published" && !payloadCoversTarget(outcome.payload, target)) {
    return { kind: "unpublished" };
  }
  return outcome;
}

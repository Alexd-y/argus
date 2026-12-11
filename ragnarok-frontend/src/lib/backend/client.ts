/**
 * Server-side proxy client for the ARGUS backend (`/api/v1`).
 *
 * The public Ragnarøk frontend keeps its full product lifecycle (Stripe,
 * entitlements, quota, retests, scan-diff, domain verification). This module
 * swaps the *source of truth* for scan progress, findings and reports from the
 * self-contained demo scanner to the real ARGUS backend when it is configured.
 *
 * It is server-only: API keys, internal URLs and tenant material never reach the
 * browser. Enabled implicitly whenever a backend URL is configured; forced off
 * with `ARGUS_DEMO_MODE`, forced on with `ARGUS_USE_BACKEND`.
 */

import "server-only";
import type { ScanTier } from "../scan-tiers";

/** Ragnarøk billing tier → canonical ARGUS scan profile. */
export function tierToScanProfile(tier: ScanTier): "quick" | "light" | "deep" {
  switch (tier) {
    case "free":
      return "quick";
    case "standard":
      return "light";
    case "premium":
      return "deep";
    default: {
      const _never: never = tier;
      void _never;
      return "quick";
    }
  }
}

/** Ragnarøk billing tier → ARGUS report tier used for the official PDF. */
export function tierToReportTier(tier: ScanTier): "midgard" | "asgard" | "valhalla" {
  switch (tier) {
    case "standard":
      return "asgard";
    case "premium":
      return "valhalla";
    case "free":
    default:
      return "midgard";
  }
}

function truthy(raw: string | undefined): boolean {
  const v = (raw || "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes" || v === "on";
}

/**
 * Resolve the server-only backend base URL (never exposed to the browser),
 * normalized to end in exactly one `/api/v1`.
 */
export function getBackendBaseUrl(): string | null {
  const raw =
    process.env.BACKEND_URL ||
    process.env.ARGUS_BACKEND_URL ||
    process.env.NEXT_PUBLIC_BACKEND_URL ||
    "";
  const trimmed = raw.trim().replace(/\/$/, "");
  if (!trimmed) return null;
  if (trimmed.endsWith("/api/v1")) return trimmed;
  return `${trimmed}/api/v1`;
}

/**
 * Resolve the server-only backend API key used to authenticate proxy calls.
 *
 * Deliberately limited to a dedicated, least-privilege gateway credential. The
 * admin key and the backend's *accepted-key list* (`ARGUS_API_KEYS`) are NOT
 * used here, so a compromised frontend process cannot wield admin privileges or
 * impersonate the server's own key set. Provision a scoped `BACKEND_API_KEY`.
 */
export function getBackendApiKey(): string | null {
  const direct = (process.env.BACKEND_API_KEY || process.env.ARGUS_GATEWAY_API_KEY || "").trim();
  return direct || null;
}

function backendAuthHeaders(): Record<string, string> {
  const key = getBackendApiKey();
  return key ? { "X-API-Key": key } : {};
}

/**
 * Only forward `X-Tenant-ID` when a concrete tenant is known: the backend
 * derives the tenant from the API key and rejects a mismatching header (403).
 */
function tenantHeader(explicit?: string): Record<string, string> {
  const tenant = (explicit || process.env.NEXT_PUBLIC_TENANT_ID || "").trim();
  return tenant ? { "X-Tenant-ID": tenant } : {};
}

/**
 * Whether scan operations proxy to the real backend. Production default:
 * enabled whenever a backend URL is configured. The self-contained demo scanner
 * is used only when no backend is configured or `ARGUS_DEMO_MODE` is set.
 */
export function isBackendProxyEnabled(): boolean {
  if (truthy(process.env.ARGUS_DEMO_MODE)) return false;
  return getBackendBaseUrl() !== null;
}

function randomId(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) return crypto.randomUUID();
  return `cid-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export interface ProxyCreateScanInput {
  target: string;
  email: string;
  tier: ScanTier;
  darkWebMonitoring?: boolean;
  engagementId?: string;
  labLeaseId?: string;
  tenantId?: string;
  correlationId?: string;
}

export interface BackendCreateScanResponse {
  scan_id: string;
  status: string;
  message?: string;
}

export interface BackendProxyError {
  status: number;
  code: string;
  error: string;
  details?: unknown;
}

/** Forward a scan-create to backend `POST /api/v1/scans`. */
export async function proxyCreateScan(
  input: ProxyCreateScanInput
): Promise<BackendCreateScanResponse> {
  const base = getBackendBaseUrl();
  if (!base) {
    throw <BackendProxyError>{ status: 503, code: "backend_unavailable", error: "Backend is not configured" };
  }

  const scanProfile = tierToScanProfile(input.tier);
  const body: Record<string, unknown> = {
    target: input.target,
    email: input.email,
    scan_profile: scanProfile,
  };
  if (scanProfile === "deep") {
    if (input.engagementId) body.engagement_id = input.engagementId;
    if (input.labLeaseId) body.lab_lease_id = input.labLeaseId;
  }
  if (input.darkWebMonitoring) {
    body.options = { dark_web: { enabled: true } };
  }

  let res: Response;
  try {
    res = await fetch(`${base}/scans`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...backendAuthHeaders(),
        ...tenantHeader(input.tenantId),
        "X-Correlation-ID": input.correlationId || randomId(),
        "Idempotency-Key": randomId(),
      },
      body: JSON.stringify(body),
      cache: "no-store",
    });
  } catch {
    throw <BackendProxyError>{ status: 502, code: "backend_unreachable", error: "Could not reach the scan backend" };
  }

  if (!res.ok) {
    let parsed: { error?: string; code?: string; details?: unknown } | null = null;
    try {
      parsed = (await res.json()) as { error?: string; code?: string; details?: unknown };
    } catch {
      // non-JSON error
    }
    throw <BackendProxyError>{
      status: res.status,
      code: parsed?.code || "scan_create_failed",
      error: parsed?.error || `Scan create failed (${res.status})`,
      details: parsed?.details,
    };
  }

  return (await res.json()) as BackendCreateScanResponse;
}

/** GET backend `/api/v1/scans/:id` — raw status passthrough. Null on any error. */
export async function proxyGetScanStatus(
  scanId: string,
  opts?: { tenantId?: string }
): Promise<Record<string, unknown> | null> {
  const base = getBackendBaseUrl();
  if (!base) return null;
  try {
    const res = await fetch(`${base}/scans/${encodeURIComponent(scanId)}`, {
      headers: { "Content-Type": "application/json", ...backendAuthHeaders(), ...tenantHeader(opts?.tenantId) },
      cache: "no-store",
    });
    if (!res.ok) return null;
    return (await res.json()) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** Raw backend finding shape (subset of `api.schemas.Finding` we consume). */
export interface BackendFinding {
  finding_id?: string | null;
  severity?: string | null;
  title?: string | null;
  description?: string | null;
  cwe?: string | null;
  cvss?: number | null;
  owasp_category?: string | null;
  confidence?: string | null;
  evidence_refs?: unknown;
  evidence_type?: string | null;
  proof_of_concept?: Record<string, unknown> | null;
  reproducible_steps?: string | null;
  applicability_notes?: string | null;
  adversarial_score?: number | null;
  affected_asset?: string | null;
  affected_endpoint?: string | null;
  affected_parameter?: string | null;
  raw_request?: string | null;
  raw_response?: string | null;
  http_method?: string | null;
  response_status?: number | null;
  observed_impact?: string | null;
  verification_command?: string | null;
  tool_name?: string | null;
  tool_version?: string | null;
  tool_command?: string | null;
  tool_output_excerpt?: string | null;
}

export interface ScanFindingsFetch {
  ok: boolean;
  findings: BackendFinding[];
}

/** GET backend `/api/v1/scans/:id/findings`. `ok:false` means the fetch FAILED. */
export async function proxyGetScanFindings(
  scanId: string,
  opts?: { tenantId?: string }
): Promise<ScanFindingsFetch> {
  const base = getBackendBaseUrl();
  if (!base) return { ok: true, findings: [] };
  try {
    const res = await fetch(`${base}/scans/${encodeURIComponent(scanId)}/findings`, {
      headers: { "Content-Type": "application/json", ...backendAuthHeaders(), ...tenantHeader(opts?.tenantId) },
      cache: "no-store",
    });
    if (!res.ok) return { ok: false, findings: [] };
    const data = await res.json();
    return { ok: true, findings: Array.isArray(data) ? (data as BackendFinding[]) : [] };
  } catch {
    return { ok: false, findings: [] };
  }
}

export interface BackendReportSummary {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  info?: number;
  technologies?: unknown;
  sslIssues?: number;
  headerIssues?: number;
  leaksFound?: boolean;
}

export interface BackendReport {
  summary?: BackendReportSummary;
  technologies?: unknown;
}

/**
 * GET the JSON report for a specific scan: `/api/v1/scans/:id/report?format=json`.
 *
 * Scoped to the scan id — never a shared `target` — so one customer cannot read
 * another customer's report for the same host. Best-effort: null on any error.
 */
export async function proxyGetScanReport(
  scanId: string,
  opts?: { tenantId?: string }
): Promise<BackendReport | null> {
  const base = getBackendBaseUrl();
  if (!base || !scanId.trim()) return null;
  try {
    const res = await fetch(
      `${base}/scans/${encodeURIComponent(scanId)}/report?format=json&redirect=false`,
      {
        headers: { "Content-Type": "application/json", ...backendAuthHeaders(), ...tenantHeader(opts?.tenantId) },
        cache: "no-store",
      }
    );
    if (!res.ok) return null;
    return normalizeBackendReport((await res.json()) as unknown);
  } catch {
    return null;
  }
}

/**
 * Pull the summary/technologies we consume out of whatever report JSON shape the
 * backend returns, tolerating nesting under `report`/`summary`.
 */
function normalizeBackendReport(data: unknown): BackendReport | null {
  if (!data || typeof data !== "object") return null;
  const obj = data as Record<string, unknown>;
  const inner =
    obj.report && typeof obj.report === "object" ? (obj.report as Record<string, unknown>) : obj;
  const summary =
    inner.summary && typeof inner.summary === "object"
      ? (inner.summary as BackendReportSummary)
      : undefined;
  const summaryObj = summary as Record<string, unknown> | undefined;
  const technologies =
    (Array.isArray(inner.technologies) && inner.technologies) ||
    (summaryObj && Array.isArray(summaryObj.technologies) ? summaryObj.technologies : undefined) ||
    undefined;
  return { summary, technologies };
}

/**
 * Minimal shape-check for the Ragnarøk 2.1.0 machine export: an `agent` block
 * stamped schemaVersion 2.1.0 with a `findings` array. Used only to decide
 * whether a stored JSON bundle is the clean export or a legacy payload that
 * needs a fresh render; the authoritative validation is `isFindingsPayload`.
 */
function looksRagnarok210(doc: unknown): boolean {
  if (!doc || typeof doc !== "object") return false;
  const obj = doc as { agent?: { schemaVersion?: unknown }; findings?: unknown };
  return obj.agent?.schemaVersion === "2.1.0" && Array.isArray(obj.findings);
}

/**
 * GET the clean Ragnarøk 2.1.0 machine export for a scan, at the scan's own tier:
 * `/scans/:id/report?format=json&tier=&redirect=false`. Returns the parsed
 * document (shape validated by the caller) or null.
 *
 * Tries the stored bundle first; when that body is NOT the 2.1.0 export (an old
 * scan whose stored JSON predates the bundle, or a tier whose JSON was never
 * stored), it retries once with `regenerate=true` to force a fresh render. The
 * 2.1.0 JSON render is light (no Chromium). Scoped to the scan id (IDOR-safe);
 * the backend applies the tier gate and returns 403 for a tier the scan lacks.
 */
export async function proxyGetScanReportDoc(
  scanId: string,
  tier: ScanTier,
  opts?: { tenantId?: string }
): Promise<unknown | null> {
  const base = getBackendBaseUrl();
  if (!base || !scanId.trim()) return null;
  const reportTier = tierToReportTier(tier);

  const fetchDoc = async (regenerate: boolean): Promise<unknown | null> => {
    const url =
      `${base}/scans/${encodeURIComponent(scanId)}/report` +
      `?format=json&tier=${encodeURIComponent(reportTier)}&redirect=false` +
      (regenerate ? "&regenerate=true" : "");
    try {
      const res = await fetch(url, {
        headers: { "Content-Type": "application/json", ...backendAuthHeaders(), ...tenantHeader(opts?.tenantId) },
        cache: "no-store",
      });
      if (!res.ok) return null;
      return (await res.json()) as unknown;
    } catch {
      return null;
    }
  };

  const stored = await fetchDoc(false);
  if (looksRagnarok210(stored)) return stored;
  const fresh = await fetchDoc(true);
  if (looksRagnarok210(fresh)) return fresh;
  return null;
}

export interface ProxyReportDownload {
  ok: true;
  status: number;
  contentType: string;
  contentDisposition: string | null;
  body: ArrayBuffer;
}

export interface ProxyReportError {
  ok: false;
  status: number;
  code: string;
  error: string;
}

/**
 * GET backend `/api/v1/scans/:id/report?format=&tier=` — rendered artifact bytes
 * with the backend's own `Content-Type`/`Content-Disposition`. The backend
 * applies tier fallback + on-demand regeneration.
 */
export async function proxyDownloadScanReport(
  scanId: string,
  opts?: { format?: string; tier?: string; document?: string; tenantId?: string }
): Promise<ProxyReportDownload | ProxyReportError> {
  const base = getBackendBaseUrl();
  if (!base) return { ok: false, status: 503, code: "backend_unavailable", error: "Backend not configured" };

  const format = (opts?.format || "pdf").trim();
  const tier = (opts?.tier || "midgard").trim();
  // pdf/html require a document (fix_actions|executive_summary|full_report); the
  // backend 400s without it. json/md/csv/xml ignore it.
  const document = (opts?.document || "").trim();
  const url =
    `${base}/scans/${encodeURIComponent(scanId)}/report` +
    `?format=${encodeURIComponent(format)}&tier=${encodeURIComponent(tier)}` +
    (document ? `&document=${encodeURIComponent(document)}` : "");

  let res: Response;
  try {
    res = await fetch(url, {
      headers: { ...backendAuthHeaders(), ...tenantHeader(opts?.tenantId) },
      cache: "no-store",
    });
  } catch {
    return { ok: false, status: 502, code: "backend_unreachable", error: "Could not reach the report backend" };
  }

  if (!res.ok) {
    let code = "report_unavailable";
    let error = `Report unavailable (${res.status})`;
    try {
      const parsed = (await res.json()) as { error?: string; code?: string; message?: string };
      if (parsed?.error) error = String(parsed.error);
      if (parsed?.message) error = String(parsed.message);
      if (parsed?.code) code = String(parsed.code);
    } catch {
      // non-JSON backend error
    }
    return { ok: false, status: res.status, code, error };
  }

  return {
    ok: true,
    status: res.status,
    contentType: res.headers.get("content-type") || "application/octet-stream",
    contentDisposition: res.headers.get("content-disposition"),
    body: await res.arrayBuffer(),
  };
}

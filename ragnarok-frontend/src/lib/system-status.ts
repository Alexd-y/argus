export type ComponentStatus =
  | "operational"
  | "degraded"
  | "partial_outage"
  | "major_outage"
  | "maintenance"
  | "unknown";

export type IncidentState = "investigating" | "identified" | "monitoring" | "resolved";

export interface StatusComponent {
  id: string;
  name: string;
  description?: string;
  status: ComponentStatus;
}

export interface IncidentUpdate {
  at: string;
  message: string;
}

export interface StatusIncident {
  id: string;
  title: string;
  state: IncidentState;
  startedAt: string;
  resolvedAt: string | null;
  updates: IncidentUpdate[];
}

export type StatusSource = "backend" | "not_configured" | "unreachable";

export interface SystemStatus {
  status: ComponentStatus;
  components: StatusComponent[];
  incidents: StatusIncident[];
  updatedAt: string | null;
  source: StatusSource;
}

export const STATUS_LABEL: Record<ComponentStatus, string> = {
  operational: "Operational",
  degraded: "Degraded performance",
  partial_outage: "Partial outage",
  major_outage: "Major outage",
  maintenance: "Under maintenance",
  unknown: "Unknown",
};

export const INCIDENT_STATE_LABEL: Record<IncidentState, string> = {
  investigating: "Investigating",
  identified: "Identified",
  monitoring: "Monitoring",
  resolved: "Resolved",
};

/** Shown until the backend reports its own list. The portal is known to be up because it is serving the page. */
const DEFAULT_COMPONENTS: Omit<StatusComponent, "status">[] = [
  { id: "portal", name: "Web portal", description: "This site, scan setup and reports" },
  { id: "scanner", name: "Scanner", description: "Runs external scans" },
  { id: "verification", name: "Domain verification", description: "DNS and file ownership checks" },
  { id: "payments", name: "Payments", description: "Checkout and billing" },
  { id: "email", name: "Email delivery", description: "Report and verification emails" },
];

const SEVERITY_ORDER: ComponentStatus[] = [
  "operational",
  "maintenance",
  "unknown",
  "degraded",
  "partial_outage",
  "major_outage",
];

const FETCH_TIMEOUT_MS = 5000;

function worstStatus(statuses: ComponentStatus[]): ComponentStatus {
  if (statuses.length === 0) return "unknown";
  return statuses.reduce((worst, s) => (SEVERITY_ORDER.indexOf(s) > SEVERITY_ORDER.indexOf(worst) ? s : worst));
}

function asStatus(value: unknown): ComponentStatus {
  return typeof value === "string" && Object.hasOwn(STATUS_LABEL, value) ? (value as ComponentStatus) : "unknown";
}

function asIncidentState(value: unknown): IncidentState {
  return typeof value === "string" && Object.hasOwn(INCIDENT_STATE_LABEL, value)
    ? (value as IncidentState)
    : "investigating";
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value : null;
}

function fallbackStatus(source: Exclude<StatusSource, "backend">): SystemStatus {
  const components = DEFAULT_COMPONENTS.map((c) => ({
    ...c,
    status: c.id === "portal" ? ("operational" as const) : ("unknown" as const),
  }));
  return { status: "unknown", components, incidents: [], updatedAt: null, source };
}

/** Normalizes the backend payload. Unknown values degrade to "unknown" rather than failing the page. */
export function parseSystemStatus(payload: unknown): SystemStatus | null {
  if (!payload || typeof payload !== "object") return null;
  const data = payload as Record<string, unknown>;
  if (!Array.isArray(data.components)) return null;

  const components: StatusComponent[] = data.components.flatMap((raw, index) => {
    if (!raw || typeof raw !== "object") return [];
    const c = raw as Record<string, unknown>;
    const name = asString(c.name);
    if (!name) return [];
    return [
      {
        id: asString(c.id) ?? `component-${index}`,
        name,
        description: asString(c.description) ?? undefined,
        status: asStatus(c.status),
      },
    ];
  });

  const incidents: StatusIncident[] = (Array.isArray(data.incidents) ? data.incidents : []).flatMap((raw, index) => {
    if (!raw || typeof raw !== "object") return [];
    const i = raw as Record<string, unknown>;
    const title = asString(i.title);
    const startedAt = asString(i.startedAt);
    if (!title || !startedAt) return [];
    const updates = (Array.isArray(i.updates) ? i.updates : []).flatMap((u) => {
      if (!u || typeof u !== "object") return [];
      const update = u as Record<string, unknown>;
      const at = asString(update.at);
      const message = asString(update.message);
      return at && message ? [{ at, message }] : [];
    });
    return [
      {
        id: asString(i.id) ?? `incident-${index}`,
        title,
        state: asIncidentState(i.state),
        startedAt,
        resolvedAt: asString(i.resolvedAt),
        updates,
      },
    ];
  });

  return {
    status: data.status === undefined ? worstStatus(components.map((c) => c.status)) : asStatus(data.status),
    components,
    incidents,
    updatedAt: asString(data.updatedAt),
    source: "backend",
  };
}

export async function getSystemStatus(): Promise<SystemStatus> {
  const url = process.env.RAGNAROK_STATUS_URL;
  if (!url) return fallbackStatus("not_configured");

  try {
    const token = process.env.RAGNAROK_STATUS_TOKEN;
    const res = await fetch(url, {
      cache: "no-store",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      headers: { Accept: "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!res.ok) return fallbackStatus("unreachable");
    return parseSystemStatus(await res.json()) ?? fallbackStatus("unreachable");
  } catch {
    return fallbackStatus("unreachable");
  }
}

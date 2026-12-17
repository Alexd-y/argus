import type { Metadata } from "next";
import { connection } from "next/server";
import { PageShell } from "@/components/PageShell";
import { StatusAutoRefresh } from "@/components/status/StatusAutoRefresh";
import {
  INCIDENT_STATE_LABEL,
  STATUS_LABEL,
  getSystemStatus,
  type ComponentStatus,
  type SystemStatus,
} from "@/lib/system-status";
import { SUPPORT_URL } from "@/lib/landing-content";
import { pageMetadata } from "@/lib/seo";

export const metadata: Metadata = pageMetadata({
  title: "System status | Ragnarøk",
  description: "Current status of the Ragnarøk portal, scanner, domain verification, payments and email delivery.",
  path: "/status",
});

const DOT: Record<ComponentStatus, string> = {
  operational: "bg-emerald-400",
  degraded: "bg-amber-400",
  partial_outage: "bg-orange-400",
  major_outage: "bg-red-500",
  maintenance: "bg-blue-400",
  unknown: "bg-neutral-500",
};

const TEXT: Record<ComponentStatus, string> = {
  operational: "text-emerald-400",
  degraded: "text-amber-300",
  partial_outage: "text-orange-300",
  major_outage: "text-red-300",
  maintenance: "text-blue-300",
  unknown: "text-neutral-400",
};

const BANNER: Record<ComponentStatus, string> = {
  operational: "border-emerald-500/40 bg-emerald-500/[0.06]",
  degraded: "border-amber-500/40 bg-amber-500/[0.06]",
  partial_outage: "border-orange-500/40 bg-orange-500/[0.06]",
  major_outage: "border-red-500/40 bg-red-500/[0.06]",
  maintenance: "border-blue-500/40 bg-blue-500/[0.06]",
  unknown: "border-neutral-700 bg-neutral-900",
};

function headline(status: SystemStatus): { title: string; detail: string } {
  if (status.source === "not_configured") {
    return {
      title: "Status monitoring is not connected yet",
      detail: "Live status for the scanner and other services will appear here once monitoring is connected.",
    };
  }
  if (status.source === "unreachable") {
    return {
      title: "Status service unavailable",
      detail: "We couldn't load live status right now. If something isn't working, contact support.",
    };
  }
  const titles: Record<ComponentStatus, string> = {
    operational: "All systems operational",
    degraded: "Some systems are running slowly",
    partial_outage: "Some systems are unavailable",
    major_outage: "Major outage",
    maintenance: "Maintenance in progress",
    unknown: "Status unknown",
  };
  return { title: titles[status.status], detail: "Updated every minute." };
}

function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("en-CA", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "America/Vancouver",
    timeZoneName: "short",
  }).format(date);
}

export default async function StatusPage() {
  await connection();
  const status = await getSystemStatus();
  const { title, detail } = headline(status);
  const openIncidents = status.incidents.filter((i) => i.state !== "resolved");
  const pastIncidents = status.incidents.filter((i) => i.state === "resolved");

  return (
    <PageShell mainClassName="py-10 sm:py-16">
      <StatusAutoRefresh />
      <div className="mx-auto w-full max-w-3xl">
        <h1 className="font-sans text-4xl sm:text-5xl font-normal tracking-[-0.035em] text-white mb-8">
          System status
        </h1>

        <div role="status" className={`flex items-start gap-4 rounded-sm border p-5 sm:p-6 mb-10 ${BANNER[status.status]}`}>
          <span aria-hidden className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${DOT[status.status]}`} />
          <div>
            <p className="font-sans text-lg sm:text-xl text-white">{title}</p>
            <p className="mt-1 text-xs text-neutral-300 leading-relaxed">
              {detail}
              {status.updatedAt && <> Last checked {formatTime(status.updatedAt)}.</>}
            </p>
          </div>
        </div>

        {openIncidents.length > 0 && (
          <section aria-labelledby="active-incidents" className="mb-10">
            <h2 id="active-incidents" className="font-sans text-xl text-white mb-4">
              Active incidents
            </h2>
            <IncidentList incidents={openIncidents} />
          </section>
        )}

        <section aria-labelledby="components-heading" className="mb-10">
          <h2 id="components-heading" className="font-sans text-xl text-white mb-4">
            Services
          </h2>
          <ul className="divide-y divide-neutral-800 rounded-sm border border-neutral-800 bg-neutral-900">
            {status.components.map((component) => (
              <li key={component.id} className="flex items-center justify-between gap-4 px-4 sm:px-5 py-4">
                <div className="min-w-0">
                  <p className="text-sm text-white">{component.name}</p>
                  {component.description && (
                    <p className="mt-0.5 text-xs text-neutral-400">{component.description}</p>
                  )}
                </div>
                <span className={`flex shrink-0 items-center gap-2 text-xs ${TEXT[component.status]}`}>
                  <span aria-hidden className={`h-2 w-2 rounded-full ${DOT[component.status]}`} />
                  {STATUS_LABEL[component.status]}
                </span>
              </li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="past-incidents">
          <h2 id="past-incidents" className="font-sans text-xl text-white mb-4">
            Past incidents
          </h2>
          {pastIncidents.length > 0 ? (
            <IncidentList incidents={pastIncidents} />
          ) : (
            <p className="text-xs text-neutral-400">
              {status.source === "backend"
                ? "No incidents reported recently."
                : "Incident history will appear here once monitoring is connected."}
            </p>
          )}
        </section>

        <p className="mt-12 text-xs text-neutral-400">
          Having trouble?{" "}
          <a href={SUPPORT_URL} className="text-neutral-200 underline underline-offset-2 hover:text-white">
            Contact support
          </a>
        </p>
      </div>
    </PageShell>
  );
}

function IncidentList({ incidents }: { incidents: SystemStatus["incidents"] }) {
  return (
    <ul className="space-y-3">
      {incidents.map((incident) => (
        <li key={incident.id} className="rounded-sm border border-neutral-800 bg-neutral-900 p-4 sm:p-5">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm text-white">{incident.title}</h3>
            <span className="text-[10px] uppercase tracking-wider text-neutral-400">
              {INCIDENT_STATE_LABEL[incident.state]}
            </span>
          </div>
          <p className="mt-1 text-xs text-neutral-400">
            Started {formatTime(incident.startedAt)}
            {incident.resolvedAt && <> · Resolved {formatTime(incident.resolvedAt)}</>}
          </p>
          {incident.updates.length > 0 && (
            <ol className="mt-3 space-y-2 border-l border-neutral-800 pl-3">
              {incident.updates.map((update) => (
                <li key={`${update.at}-${update.message}`} className="text-xs text-neutral-300 leading-relaxed">
                  <span className="text-neutral-400">{formatTime(update.at)}</span> · {update.message}
                </li>
              ))}
            </ol>
          )}
        </li>
      ))}
    </ul>
  );
}

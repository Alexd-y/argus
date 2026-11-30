"use client";

import { useCallback, useEffect, useMemo, useState } from "react";

import {
  checkIntegrationBalance,
  deleteIntegrationCredential,
  getIntegrationsCatalog,
  saveIntegrationCredential,
  testIntegration,
  type IntegrationBalanceResult,
  type IntegrationProbeResult,
  type IntegrationResource,
  type IntegrationsCatalog,
} from "./integrationsActions";

type ResourceResult = {
  test?: IntegrationProbeResult;
  balance?: IntegrationBalanceResult;
  message?: string;
  error?: string;
};

const STATUS_COLOR: Record<string, string> = {
  ok: "text-emerald-300 bg-emerald-500/10",
  auth_failed: "text-red-300 bg-red-500/10",
  unreachable: "text-red-300 bg-red-500/10",
  error: "text-red-300 bg-red-500/10",
  rate_limited: "text-amber-300 bg-amber-500/10",
  not_configured: "text-[var(--text-muted)] bg-[var(--bg-tertiary)]",
  unsupported: "text-[var(--text-muted)] bg-[var(--bg-tertiary)]",
};

function statusClass(status: string): string {
  return STATUS_COLOR[status] ?? "text-[var(--text-secondary)] bg-[var(--bg-tertiary)]";
}

function sourceBadge(source: string): { label: string; cls: string } {
  if (source === "db") return { label: "stored", cls: "text-emerald-300 bg-emerald-500/10" };
  if (source === "env") return { label: "from .env", cls: "text-blue-300 bg-blue-500/10" };
  return { label: "not set", cls: "text-[var(--text-muted)] bg-[var(--bg-tertiary)]" };
}

function ResourceCard({
  resource,
  onChanged,
}: {
  resource: IntegrationResource;
  onChanged: () => void;
}) {
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [result, setResult] = useState<ResourceResult>({});

  const setDraft = (env: string, v: string) =>
    setDrafts((d) => ({ ...d, [env]: v }));

  const save = useCallback(async () => {
    setBusy("save");
    setResult({});
    try {
      let savedAny = false;
      for (const f of resource.fields) {
        const v = (drafts[f.env_name] ?? "").trim();
        if (v === "") continue; // blank = keep current
        await saveIntegrationCredential(f.env_name, v);
        savedAny = true;
      }
      setDrafts({});
      setResult({ message: savedAny ? "Saved — applied without restart." : "Nothing to save." });
      if (savedAny) onChanged();
    } catch (e) {
      setResult({ error: e instanceof Error ? e.message : "Save failed" });
    } finally {
      setBusy(null);
    }
  }, [drafts, resource.fields, onChanged]);

  const runTest = useCallback(async () => {
    setBusy("test");
    setResult({});
    try {
      setResult({ test: await testIntegration(resource.id) });
    } catch (e) {
      setResult({ error: e instanceof Error ? e.message : "Test failed" });
    } finally {
      setBusy(null);
    }
  }, [resource.id]);

  const runBalance = useCallback(async () => {
    setBusy("balance");
    setResult({});
    try {
      setResult({ balance: await checkIntegrationBalance(resource.id) });
    } catch (e) {
      setResult({ error: e instanceof Error ? e.message : "Balance check failed" });
    } finally {
      setBusy(null);
    }
  }, [resource.id]);

  const clearField = useCallback(
    async (env: string) => {
      setBusy(`clear:${env}`);
      setResult({});
      try {
        await deleteIntegrationCredential(env);
        setResult({ message: "Cleared — reverted to .env value." });
        onChanged();
      } catch (e) {
        setResult({ error: e instanceof Error ? e.message : "Clear failed" });
      } finally {
        setBusy(null);
      }
    },
    [onChanged],
  );

  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-primary)] p-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-sm font-semibold text-[var(--text-primary)]">{resource.title}</span>
        </div>
        <div className="flex items-center gap-1.5">
          {resource.can_test ? (
            <button
              type="button"
              onClick={runTest}
              disabled={busy !== null}
              className="rounded border border-[var(--border)] bg-[var(--bg-secondary)] px-2 py-1 text-xs text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-tertiary)] disabled:opacity-50"
            >
              {busy === "test" ? "Testing…" : "Test"}
            </button>
          ) : null}
          {resource.can_balance ? (
            <button
              type="button"
              onClick={runBalance}
              disabled={busy !== null}
              className="rounded border border-[var(--border)] bg-[var(--bg-secondary)] px-2 py-1 text-xs text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-tertiary)] disabled:opacity-50"
            >
              {busy === "balance" ? "…" : "Balance"}
            </button>
          ) : null}
          <button
            type="button"
            onClick={save}
            disabled={busy !== null}
            className="rounded bg-[var(--accent)] px-2.5 py-1 text-xs font-medium text-[var(--on-accent)] transition-colors hover:bg-[var(--accent-hover)] disabled:opacity-50"
          >
            {busy === "save" ? "Saving…" : "Save"}
          </button>
        </div>
      </div>

      <div className="space-y-2">
        {resource.fields.map((f) => {
          const badge = sourceBadge(f.source);
          return (
            <div key={f.env_name} className="flex flex-col gap-1 sm:flex-row sm:items-center sm:gap-2">
              <div className="flex w-full items-center gap-2 sm:w-48 sm:shrink-0">
                <label className="text-xs text-[var(--text-secondary)]" htmlFor={`in-${f.env_name}`}>
                  {f.label}
                </label>
                <span className={`rounded px-1.5 py-0.5 text-[10px] ${badge.cls}`}>{badge.label}</span>
              </div>
              <div className="flex w-full items-center gap-2">
                <input
                  id={`in-${f.env_name}`}
                  type={f.secret ? "password" : "text"}
                  autoComplete="off"
                  spellCheck={false}
                  defaultValue={f.secret ? "" : f.value}
                  placeholder={
                    f.secret
                      ? f.is_set
                        ? `•••${f.last4} — leave blank to keep`
                        : "enter value"
                      : f.env_name
                  }
                  onChange={(e) => setDraft(f.env_name, e.target.value)}
                  className="w-full rounded border border-[var(--border)] bg-[var(--bg-secondary)] px-2 py-1 font-mono text-xs text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus-visible:ring-1 focus-visible:ring-[var(--accent)] focus-visible:outline-none"
                />
                {f.source === "db" ? (
                  <button
                    type="button"
                    title="Clear stored value (revert to .env)"
                    onClick={() => clearField(f.env_name)}
                    disabled={busy !== null}
                    className="shrink-0 rounded border border-[var(--border)] px-1.5 py-1 text-[10px] text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-tertiary)] disabled:opacity-50"
                  >
                    Clear
                  </button>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>

      {resource.note ? (
        <p className="mt-2 text-[10px] text-[var(--text-muted)]">{resource.note}</p>
      ) : null}

      {result.test ? (
        <div className="mt-2 flex items-center gap-2 text-xs">
          <span className={`rounded px-1.5 py-0.5 font-medium ${statusClass(result.test.status)}`}>
            {result.test.status}
          </span>
          <span className="text-[var(--text-muted)]">
            {result.test.detail}
            {result.test.latency_ms != null ? ` · ${result.test.latency_ms}ms` : ""}
          </span>
        </div>
      ) : null}
      {result.balance ? (
        <div className="mt-2 text-xs text-[var(--text-secondary)]">
          {result.balance.available ? (
            <span>
              <span className="text-[var(--text-muted)]">{result.balance.label}:</span>{" "}
              <span className="font-semibold text-[var(--text-primary)]">{result.balance.value}</span>
              {result.balance.detail ? (
                <span className="text-[var(--text-muted)]"> · {result.balance.detail}</span>
              ) : null}
            </span>
          ) : (
            <span className="text-[var(--text-muted)]">
              balance unavailable{result.balance.detail ? ` — ${result.balance.detail}` : ""}
            </span>
          )}
        </div>
      ) : null}
      {result.message ? (
        <p className="mt-2 text-xs text-emerald-300">{result.message}</p>
      ) : null}
      {result.error ? (
        <p className="mt-2 text-xs text-red-300" role="alert">{result.error}</p>
      ) : null}
    </div>
  );
}

export function IntegrationsPanel() {
  const [catalog, setCatalog] = useState<IntegrationsCatalog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const reload = useCallback(async () => {
    try {
      setCatalog(await getIntegrationsCatalog());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load integrations");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  const byGroup = useMemo(() => {
    const map = new Map<string, IntegrationResource[]>();
    for (const g of catalog?.groups ?? []) map.set(g, []);
    for (const r of catalog?.resources ?? []) {
      if (!map.has(r.group)) map.set(r.group, []);
      map.get(r.group)!.push(r);
    }
    return map;
  }, [catalog]);

  return (
    <div className="rounded-lg border border-[var(--border)] bg-[var(--bg-secondary)]">
      <div className="border-b border-[var(--border)] px-4 py-3">
        <h2 className="text-sm font-semibold text-[var(--text-primary)]">Integrations &amp; API Keys</h2>
        <p className="mt-0.5 text-xs text-[var(--text-muted)]">
          Enter keys for cloud LLMs, OSINT sources, infra and more. Saved keys are encrypted at rest
          and applied without a restart. Test the connection and check remaining balance where supported.
        </p>
      </div>

      {loading ? (
        <div className="flex items-center justify-center py-8">
          <div className="h-6 w-6 animate-spin rounded-full border-2 border-[var(--border)] border-t-[var(--accent)]" />
        </div>
      ) : error ? (
        <div className="flex flex-col items-center gap-2 px-6 py-8 text-center">
          <p className="text-sm text-red-300" role="alert">{error}</p>
          <button
            type="button"
            onClick={() => { setLoading(true); void reload(); }}
            className="rounded border border-[var(--border)] bg-[var(--bg-secondary)] px-3 py-1.5 text-sm text-[var(--text-secondary)] hover:bg-[var(--bg-tertiary)]"
          >
            Retry
          </button>
        </div>
      ) : (
        <div className="space-y-5 p-4">
          {[...byGroup.entries()].map(([group, resources]) =>
            resources.length === 0 ? null : (
              <div key={group}>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-[var(--text-muted)]">
                  {group}
                </h3>
                <div className="grid gap-3">
                  {resources.map((r) => (
                    <ResourceCard key={r.id} resource={r} onChanged={() => void reload()} />
                  ))}
                </div>
              </div>
            ),
          )}
        </div>
      )}
    </div>
  );
}

"use server";

import { callAdminBackendJson } from "@/lib/serverAdminBackend";

export type IntegrationFieldStatus = {
  env_name: string;
  label: string;
  secret: boolean;
  is_set: boolean;
  source: "db" | "env" | "unset";
  last4: string;
  value: string;
  enabled: boolean;
};

export type IntegrationResource = {
  id: string;
  title: string;
  group: string;
  fields: IntegrationFieldStatus[];
  can_test: boolean;
  can_balance: boolean;
  note: string;
};

export type IntegrationsCatalog = {
  groups: string[];
  resources: IntegrationResource[];
};

export type IntegrationProbeResult = {
  ok: boolean;
  status: string;
  detail: string;
  latency_ms: number | null;
};

export type IntegrationBalanceResult = {
  available: boolean;
  label: string;
  value: string;
  detail: string;
};

export async function getIntegrationsCatalog(): Promise<IntegrationsCatalog> {
  const r = await callAdminBackendJson<IntegrationsCatalog>("/integrations/catalog");
  if (!r.ok) throw new Error(r.error);
  return r.data;
}

export async function saveIntegrationCredential(
  keyName: string,
  value: string,
): Promise<{ ok: boolean; key_name: string; last4: string }> {
  const r = await callAdminBackendJson<{ ok: boolean; key_name: string; last4: string }>(
    `/integrations/credentials/${encodeURIComponent(keyName)}`,
    { method: "PUT", body: JSON.stringify({ value }) },
  );
  if (!r.ok) throw new Error(r.error);
  return r.data;
}

export async function deleteIntegrationCredential(
  keyName: string,
): Promise<{ ok: boolean; removed: boolean }> {
  const r = await callAdminBackendJson<{ ok: boolean; removed: boolean }>(
    `/integrations/credentials/${encodeURIComponent(keyName)}`,
    { method: "DELETE" },
  );
  if (!r.ok) throw new Error(r.error);
  return r.data;
}

export async function testIntegration(resourceId: string): Promise<IntegrationProbeResult> {
  const r = await callAdminBackendJson<IntegrationProbeResult>(
    `/integrations/${encodeURIComponent(resourceId)}/test`,
    { method: "POST" },
  );
  if (!r.ok) throw new Error(r.error);
  return r.data;
}

export async function checkIntegrationBalance(
  resourceId: string,
): Promise<IntegrationBalanceResult> {
  const r = await callAdminBackendJson<IntegrationBalanceResult>(
    `/integrations/${encodeURIComponent(resourceId)}/balance`,
    { method: "POST" },
  );
  if (!r.ok) throw new Error(r.error);
  return r.data;
}

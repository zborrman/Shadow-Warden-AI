"use client";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { LivePage, Panel, Kpi, Pill, RecordsTable } from "@/components/ui/live";
import { DataUnavailable } from "@/components/ui/data-unavailable";
import { liveGet, rowsOf, fmtDate, TENANT_ID } from "@/lib/live";

type Policy = {
  tenant_id: string;
  settings: { default_class?: string; block_cloud_yellow?: boolean };
  rules: Record<string, unknown>[];
  builtin_categories: Record<string, { level: string; description: string }>;
};

const LEVEL_TONE: Record<string, "good" | "warn" | "bad"> = { green: "good", yellow: "warn", red: "bad" };

export default function PoliciesPage() {
  const q = useQuery({
    queryKey: ["/policy", TENANT_ID],
    queryFn: () => liveGet<Policy>(`/policy/${encodeURIComponent(TENANT_ID)}`),
    retry: false,
  });
  const p = q.data;
  const builtins = Object.entries(p?.builtin_categories ?? {}).map(([name, c]) => ({ name, ...c }));
  const custom = rowsOf(p?.rules ?? []);

  return (
    <LivePage
      title="Policies & Rules"
      subtitle="Data classification policy — which data may go to a cloud model, and the rules that decide it"
    >
      {q.isLoading && <div className="h-24 rounded-lg bg-surface-3 animate-pulse" />}
      {q.isError && <DataUnavailable what="Data classification policy" />}
      {p && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Kpi label="Tenant" value={<span className="font-mono text-sm">{p.tenant_id}</span>} />
            <Kpi
              label="Default class"
              value={<Pill value={p.settings.default_class ?? "—"} tone={LEVEL_TONE[p.settings.default_class ?? ""]} />}
            />
            <Kpi
              label="Yellow data to cloud AI"
              value={<Pill value={p.settings.block_cloud_yellow ? "blocked" : "allowed"} />}
              sub={p.settings.block_cloud_yellow ? "local models only" : "allowed, with an advisory"}
            />
            <Kpi label="Custom rules" value={custom.length} />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Built-in categories">
              <RecordsTable
                empty="No built-in categories reported."
                rows={builtins}
                cols={[
                  { key: "name", label: "Category", mono: true },
                  { key: "level", label: "Class", render: r => <Pill value={r.level} tone={LEVEL_TONE[String(r.level)]} /> },
                  { key: "description", label: "Description" },
                ]}
              />
            </Panel>
            <Panel title="Custom rules">
              <RecordsTable
                empty="This tenant has no custom rules."
                rows={custom}
                cols={[
                  { key: "data_class", label: "Class", render: r => <Pill value={r.data_class} tone={LEVEL_TONE[String(r.data_class)]} /> },
                  { key: "trigger_type", label: "Trigger" },
                  { key: "value", label: "Value", mono: true },
                  { key: "description", label: "Description" },
                  { key: "created_at", label: "Added", render: r => fmtDate(r.created_at) },
                ]}
              />
            </Panel>
          </div>

          <p className="text-[11px] text-gray-500">
            Detection rules written by the Evolution Engine live in the rule ledger — see{" "}
            <Link href="/evolution" className="text-gray-300 underline">Evolution Log</Link>.
            Changing the policy is done through the API; this page only reads it.
          </p>
        </>
      )}
    </LivePage>
  );
}

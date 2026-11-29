"use client";
import { useQuery } from "@tanstack/react-query";
import { LivePage, Panel, Kpi, Pill, RecordsTable } from "@/components/ui/live";
import { DataUnavailable } from "@/components/ui/data-unavailable";
import { liveGet, fmtDate } from "@/lib/live";

type Stage = { status: string; error?: string; model_loaded?: boolean; redis_latency_ms?: number | null };
type Pipeline = {
  status: string;
  stages: Record<string, Stage>;
  degraded_stages: string[];
  pqc?: { ok: boolean; detail?: string };
  journal?: { entries?: number; bytes?: number; oldest_ts?: string; oldest_age_days?: number; bounded?: boolean };
  canary?: { available?: boolean; healthy?: boolean; age_s?: number };
};

// The nine /filter stages in pipeline order (warden/CLAUDE.md), with what each does.
const STAGES: [string, string, string][] = [
  ["topology", "Topological Gatekeeper", "n-gram point cloud → Betti numbers; drops noise before any model runs"],
  ["obfuscation", "Obfuscation Decoder", "base64, hex, ROT13, homoglyphs, word-split — decoded up to 3 levels deep"],
  ["secrets", "Secret Redactor", "15 secret/PII patterns plus an entropy scan for unknown keys"],
  ["semantic_rules", "Semantic Rules", "rule engine with compound-risk escalation"],
  ["brain", "Semantic Brain", "MiniLM embeddings, cosine + hyperbolic distance to the attack corpus"],
  ["causal", "Causal Arbiter", "Bayesian DAG for the grey zone between allow and block"],
  ["phish", "Phish Guard", "URL phishing and social-engineering detection"],
  ["ers", "Entity Risk Score", "per-caller sliding window in Redis; shadow ban at 0.75"],
  ["decision", "Decision", "combines the stages into allow / flag / block"],
];

export default function DetectionEnginesPage() {
  const q = useQuery({
    queryKey: ["/health/pipeline", "deep"],
    queryFn: () => liveGet<Pipeline>("/health/pipeline", { deep: "true" }),
    retry: false,
    refetchInterval: 60_000,
  });
  const d = q.data;

  const rows = STAGES.map(([key, name, what]) => {
    const st = d?.stages?.[key];
    const detail =
      key === "brain" && st ? (st.model_loaded ? "model loaded" : "model loading")
      : key === "ers" && st?.redis_latency_ms != null ? `Redis ${st.redis_latency_ms} ms`
      : st?.error ?? "";
    return { stage: name, what, status: st?.status ?? "missing", detail };
  });

  return (
    <LivePage
      title="Detection Engines"
      subtitle="The nine stages every /filter request passes through, as the gateway reports them now"
    >
      {q.isLoading && <div className="h-24 rounded-lg bg-surface-3 animate-pulse" />}
      {q.isError && <DataUnavailable what="Pipeline health" />}
      {d && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Kpi label="Pipeline" value={<Pill value={d.status} />} sub={`${d.degraded_stages.length} degraded stage(s)`} />
            <Kpi
              label="Live canary"
              value={d.canary?.available ? <Pill value={d.canary.healthy ? "ok" : "degraded"} /> : "—"}
              sub={d.canary?.available ? `known attacks replayed ${Math.round(d.canary.age_s ?? 0)} s ago` : "not run"}
            />
            <Kpi label="Post-quantum crypto" value={<Pill value={d.pqc?.ok ? "ok" : "unavailable"} />} sub={d.pqc?.detail} />
            <Kpi
              label="Event journal"
              value={d.journal?.entries?.toLocaleString() ?? "—"}
              sub={d.journal?.oldest_ts ? `oldest entry ${fmtDate(d.journal.oldest_ts)}` : undefined}
            />
          </div>

          <Panel title="Stages, in pipeline order">
            <RecordsTable
              empty="The gateway reported no stages."
              rows={rows}
              cols={[
                { key: "stage", label: "Stage" },
                { key: "what", label: "What it does" },
                { key: "status", label: "Status", render: r => <Pill value={r.status} /> },
                { key: "detail", label: "Detail", mono: true },
              ]}
            />
            <p className="text-[11px] text-gray-500 mt-3">
              A stage is &quot;ok&quot; when its module loads and its dependency answers; the live canary
              replays known attacks and clean prompts through the real pipeline. Detection rates are
              not shown here: nothing on this page measures them.
            </p>
          </Panel>
        </>
      )}
    </LivePage>
  );
}

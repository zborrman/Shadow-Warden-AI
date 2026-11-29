"use client";
import { useQuery } from "@tanstack/react-query";
import { LivePage, Panel, Kpi, Pill, RecordsTable } from "@/components/ui/live";
import { DataUnavailable } from "@/components/ui/data-unavailable";
import { liveGet } from "@/lib/live";

type Descriptor = {
  name: string;
  url?: string;
  transport?: string;
  protocol_versions?: string[];
  documentation?: string;
  auth?: unknown;
  tools?: { name: string; endpoint?: string; method?: string; price_usd?: string }[];
};
type Pricing = { default_price_usd: string; tools: Record<string, string>; payment_methods: string[] };

export default function McpGatewayPage() {
  const desc = useQuery({
    queryKey: ["/.well-known/mcp.json"],
    queryFn: () => liveGet<Descriptor>("/.well-known/mcp.json"),
    retry: false,
  });
  const price = useQuery({
    queryKey: ["/mcp/pricing"],
    queryFn: () => liveGet<Pricing>("/mcp/pricing"),
    retry: false,
  });
  const d = desc.data;
  const p = price.data;

  return (
    <LivePage
      title="MCP Gateway"
      subtitle="The Model Context Protocol server agents connect to — what it advertises and what each tool costs"
    >
      <Panel title="Published descriptor (/.well-known/mcp.json)">
        {desc.isLoading && <div className="h-20 rounded-lg bg-surface-3 animate-pulse" />}
        {desc.isError && <DataUnavailable what="MCP descriptor" />}
        {d && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <Kpi label="Server" value={<span className="text-sm">{d.name}</span>} />
              <Kpi label="Transport" value={<span className="font-mono text-sm">{d.transport ?? "—"}</span>} />
              <Kpi
                label="Protocol versions"
                value={d.protocol_versions?.length ?? 0}
                sub={(d.protocol_versions ?? []).join(" · ")}
              />
              <Kpi label="Free tools" value={d.tools?.length ?? 0} sub="advertised without payment" />
            </div>
            <RecordsTable
              empty="The descriptor lists no tools."
              rows={(d.tools ?? []) as Record<string, unknown>[]}
              cols={[
                { key: "name", label: "Tool", mono: true },
                { key: "method", label: "Method", mono: true },
                { key: "endpoint", label: "Endpoint", mono: true },
                { key: "price_usd", label: "Price (USD)", mono: true, render: r => `$${String(r.price_usd ?? "—")}` },
              ]}
            />
          </div>
        )}
      </Panel>

      <Panel title="Paid tool prices (/mcp/pricing)">
        {price.isLoading && <div className="h-20 rounded-lg bg-surface-3 animate-pulse" />}
        {price.isError && <DataUnavailable what="MCP pricing" />}
        {p && (
          <>
            <div className="flex flex-wrap gap-2 mb-3 items-center text-xs text-gray-400">
              Payment methods:
              {p.payment_methods.map(m => <Pill key={m} value={m} tone="mute" />)}
              <span className="ml-2">default ${p.default_price_usd} per call</span>
            </div>
            <RecordsTable
              empty="No per-tool prices."
              rows={Object.entries(p.tools).map(([tool, usd]) => ({ tool, usd }))}
              cols={[
                { key: "tool", label: "Tool", mono: true },
                { key: "usd", label: "Price per call (USD)", mono: true, render: r => `$${r.usd}` },
              ]}
            />
            <p className="text-[11px] text-gray-500 mt-3">
              Prices as the gateway quotes them. They are not sold on any plan page, and no call has
              been billed through them unless the billing ledger says so.
            </p>
          </>
        )}
      </Panel>
    </LivePage>
  );
}

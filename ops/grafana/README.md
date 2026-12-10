# Agentic shop telemetry (Task 15)

- `dashboards/agentic-shop-live.json` — Grafana dashboard (datasource uid `prometheus`, variable `store_slug`).
  To provision it, copy it into `grafana/dashboards/`; Grafana picks it up within 30 s. Not copied by default
  so the dashboard does not show empty panels before the scrape job exists.
- `prometheus.yml` — scrape job example (token via `credentials_file`).
- Gateway env: `METRICS_SCRAPE_TOKEN` (required for the endpoint to answer), and optionally
  `GRAFANA_LIVE_PUSH_URL` + `GRAFANA_LIVE_TOKEN` for a live push of event counts (bounded tags only,
  1 s timeout, dropped when Grafana is slow or down).
- Grafana and Prometheus stay on loopback / the compose network; the pinned Grafana (13.1.3) is newer than
  the CVE-2026-28376 fix line.

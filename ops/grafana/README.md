# Agentic shop telemetry (Task 15)

Files in this folder:

- `prometheus.yml` - example scrape job. Target `warden:8001` (the gateway port inside the compose
  network), path `/internal/metrics`, bearer token read from a file with `credentials_file`.
- `dashboards/agentic-shop-live.json` - Grafana dashboard (datasource uid `prometheus`,
  variable `store_slug`).

## Connect it in three steps

1. **Token.** Put a long random value in `METRICS_SCRAPE_TOKEN` in the server `.env`
   (`/opt/shadow-warden/.env`). Write the same value, alone on one line, to a separate file
   outside git (for example `/opt/shadow-warden/secrets/metrics_scrape_token`, mode 0600) and
   mount it read-only into the Prometheus service at `/etc/prometheus/secrets/`. Never put the
   token itself in `prometheus.yml`. With no token set, the endpoint answers 503 and exposes nothing;
   a wrong or missing token is a 401.
2. **Scrape job.** Merge the job from `prometheus.yml` into the Prometheus config on that host and
   reload it (`curl -X POST http://127.0.0.1:9090/-/reload`). The endpoint is hidden from requests
   that came through Cloudflare, so it is reachable only from the compose network.
3. **Dashboard.** Import it by hand: Dashboards -> New -> Import, upload
   `ops/grafana/dashboards/agentic-shop-live.json`, pick your Prometheus data source. It is not
   provisioned automatically, so no empty panels show before the scrape job exists.

## Environment variables (server `.env`, passed through `docker-compose.yml` to `warden`)

| Variable | Needed | Meaning |
|----------|--------|---------|
| `METRICS_SCRAPE_TOKEN` | yes, for the endpoint to answer | Bearer token Prometheus presents. |
| `GRAFANA_LIVE_PUSH_URL` | optional | Grafana Live push endpoint, for example `http://grafana:3000/api/live/push/<stream>`. |
| `GRAFANA_LIVE_TOKEN` | optional | Token of a Grafana service account with the Editor role. |

The Live push sends event counts only, with bounded tags and no store slug. It has a 1 s timeout and
is dropped when Grafana is slow or down, so it can never slow a request.

## Grafana version

Use Grafana **12.4.3 or newer**. The compose file pins `grafana/grafana:13.1.3`. Grafana is bound to
`127.0.0.1:3001` on the host (reach it with `ssh -L 3001:127.0.0.1:3001 root@<host>`); inside the
compose network it answers on `grafana:3000`.

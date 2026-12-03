# aja audit dashboard for Grafana

## Webhook

Add the `loki` webhook to `aja-poc`. aja then pushes the audit events to Loki:

```json
"webhooks": [{"name": "loki", "url": "https://loki.example/loki/api/v1/push", "format": "loki"}]
```

Each event is one log line that holds the AuditEvent JSON. The stream labels are `app="aja"`, `event` and `kind`.

## Import the dashboard

1. In Grafana, select **Dashboards → New → Import**.
2. Upload `aja-audit.json`, or paste its contents.
3. On the import screen, select your Loki datasource for the `DS` variable.
4. Save the dashboard.

The dashboard has the title "aja audit" (uid `aja-audit`). It shows the last 24 h and refreshes every 1 m. The variables `agent` and `event` filter all panels. Each variable allows "All" and more than one value.

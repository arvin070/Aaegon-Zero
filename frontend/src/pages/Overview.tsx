import { AlertChart } from "../charts";
import { LiveFeed } from "../events";
import { link, usePoll } from "../hooks";
import type {
  AlertBucket,
  IncidentPage,
  ResponseAction,
  ServiceHealth,
} from "../types";
import { AssetName, Check, Loaded, Page, Panel, SeverityBadge, dateTime } from "../ui";

function summarize(buckets: AlertBucket[] | null): string {
  if (!buckets) return "Recent alerts, active incidents and anything that needs you.";
  const total = buckets.reduce((sum, bucket) => sum + bucket.count, 0);
  const serious = buckets
    .filter((bucket) => bucket.severity === "critical" || bucket.severity === "high")
    .reduce((sum, bucket) => sum + bucket.count, 0);
  if (total === 0) return "No alerts in the last 24 hours.";
  return `Alerts in the last 24 hours: ${total}. High or critical: ${serious}.`;
}

export default function Overview() {
  const alerts = usePoll<AlertBucket[]>("/alerts/summary?hours=24", 60);
  const incidents = usePoll<IncidentPage>("/incidents?min_severity=low&limit=50");
  const waiting = usePoll<ResponseAction[]>("/response/actions?status=proposed", 15);
  const health = usePoll<ServiceHealth>("/recovery/services");

  return (
    <Page title="Overview" summary={summarize(alerts.data)}>
      <Panel title="Alerts by hour" wide>
        <Loaded state={alerts}>{(data) => <AlertChart buckets={data} />}</Loaded>
      </Panel>

      <Panel title="Active incidents" actions={<a href={link("incidents")}>All incidents</a>}>
        <Loaded state={incidents}>
          {(data) => {
            const active = data.incidents
              .filter((incident) => incident.active)
              .sort((a, b) => b.risk_score - a.risk_score)
              .slice(0, 8);
            if (active.length === 0) return <p className="muted">No active incidents.</p>;
            return (
              <ul className="item-list">
                {active.map((incident) => (
                  <li key={incident.id}>
                    <a href={link("incidents", incident.id)}>{incident.title}</a>
                    <p className="muted">
                      <SeverityBadge severity={incident.severity} />
                      {incident.asset_ids.slice(0, 3).map((id) => (
                        <AssetName key={id} id={id} />
                      ))}
                      <span>{dateTime(incident.last_seen)}</span>
                    </p>
                  </li>
                ))}
              </ul>
            );
          }}
        </Loaded>
      </Panel>

      <Panel title="Needs attention">
        <h3>Waiting for approval</h3>
        <Loaded state={waiting}>
          {(data) => (
            <p>
              {data.length === 0 ? (
                "No actions are waiting."
              ) : (
                <a href={link("containment")}>Review proposed actions ({data.length})</a>
              )}
            </p>
          )}
        </Loaded>
        <h3>Platform services</h3>
        <Loaded state={health}>
          {(data) => {
            const failed = Object.entries(data.services)
              .filter(([, healthy]) => !healthy)
              .map(([name]) => name);
            if (!data.checked_at) return <p className="muted">Not checked yet.</p>;
            return failed.length === 0 ? (
              <Check ok>All checked services are working</Check>
            ) : (
              <p>
                <Check ok={false}>Not responding: {failed.join(", ")}.</Check>{" "}
                <a href={link("recovery")}>See recovery steps</a>
              </p>
            );
          }}
        </Loaded>
      </Panel>

      <Panel title="Live events" wide>
        <LiveFeed />
      </Panel>
    </Page>
  );
}

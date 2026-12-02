import { useState } from "react";
import { Review } from "../Review";
import { download, post } from "../api";
import { link, useAction, usePoll, useRoute } from "../hooks";
import { useSession } from "../session";
import type { IncidentDetail, IncidentPage, Report, Severity } from "../types";
import {
  AssetName,
  Button,
  Facts,
  Loaded,
  Notice,
  Page,
  Panel,
  SeverityBadge,
  SimulatedTag,
  Table,
  dateTime,
  isSimulated,
  percent,
  words,
} from "../ui";

export default function Incidents() {
  const [, selected] = useRoute();
  return selected ? <Detail key={selected} id={selected} /> : <List />;
}

function List() {
  const [minimum, setMinimum] = useState<Severity>("low");
  const incidents = usePoll<IncidentPage>(
    `/incidents?min_severity=${minimum}&limit=100`,
  );
  return (
    <Page
      title="Incidents"
      summary="Related alerts, grouped together. Each link is a lead to check, not proof."
    >
      <Panel
        title="Recent incidents"
        wide
        actions={
          <label className="inline">
            Show
            <select
              value={minimum}
              onChange={(event) => setMinimum(event.target.value as Severity)}
            >
              <option value="info">All severities</option>
              <option value="low">Low and above</option>
              <option value="medium">Medium and above</option>
              <option value="high">High and above</option>
            </select>
          </label>
        }
      >
        <Loaded state={incidents}>
          {(data) =>
            data.incidents.length === 0 ? (
              <p className="muted">No incidents match.</p>
            ) : (
              <>
                <Table
                  label="Recent incidents"
                  headings={["Severity", "Incident", "Devices", "Alerts", "Last activity"]}
                >
                  {data.incidents.map((incident) => (
                    <tr key={incident.id}>
                      <td>
                        <SeverityBadge severity={incident.severity} />
                      </td>
                      <td>
                        <a href={link("incidents", incident.id)}>{incident.title}</a>
                        {incident.active && <span className="tag">Active</span>}
                      </td>
                      <td>
                        {incident.asset_ids.slice(0, 3).map((id) => (
                          <AssetName key={id} id={id} />
                        ))}
                      </td>
                      <td>{incident.alert_count}</td>
                      <td>{dateTime(incident.last_seen)}</td>
                    </tr>
                  ))}
                </Table>
                {data.next && (
                  <p className="muted">Only the 100 most recent are shown.</p>
                )}
              </>
            )
          }
        </Loaded>
      </Panel>
      <Panel title="Reports" wide>
        <Reports />
      </Panel>
    </Page>
  );
}

function Detail({ id }: { id: string }) {
  const detail = usePoll<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`);
  const incident = detail.data?.incident;
  const simulated = incident !== undefined && incident.asset_ids.every(isSimulated);
  return (
    <Page
      title={incident?.title ?? "Incident"}
      summary={<a href={link("incidents")}>Back to all incidents</a>}
    >
      {simulated && (
        <Notice simulated>
          <SimulatedTag /> This incident did not happen on a real system.
        </Notice>
      )}
      <Panel title="Summary">
        <Loaded state={detail}>
          {({ incident: item }) => (
            <>
              <Facts
                items={[
                  ["Severity", <SeverityBadge severity={item.severity} />],
                  ["Risk", `${item.risk_score.toFixed(1)} out of 100`],
                  ["Status", item.active ? "Active" : "No recent activity"],
                  ["Alerts", item.alert_count],
                  ["Started", dateTime(item.first_seen)],
                  ["Last activity", dateTime(item.last_seen)],
                  [
                    "Devices",
                    item.asset_ids.map((asset) => <AssetName key={asset} id={asset} />),
                  ],
                  [
                    "MITRE techniques",
                    item.techniques.map((technique) => technique.id).join(", ") || "None",
                  ],
                ]}
              />
              <h3>Why it has this risk</h3>
              <ul>
                {item.factors.map((factor) => (
                  <li key={factor.name}>
                    {factor.detail}: {factor.weight.toFixed(1)} points
                  </li>
                ))}
              </ul>
            </>
          )}
        </Loaded>
      </Panel>

      {incident && (
        <Panel title="Review and reports">
          <Review subject="incident" id={incident.id} />
          <h3>Reports</h3>
          <Reports incidentId={incident.id} />
        </Panel>
      )}

      <Panel title="Timeline" wide>
        <Loaded state={detail}>
          {(data) => (
            <>
              {!data.graph_complete && (
                <Notice>
                  This incident began before the graph's current time window, so some
                  links and paths may be missing.
                </Notice>
              )}
              {data.chain_truncated && (
                <Notice>Only the 50 steps with the highest risk are shown.</Notice>
              )}
              <ol className="timeline">
                {data.chain.map((step) => (
                  <li key={step.alert_id}>
                    <time dateTime={step.time}>{dateTime(step.time)}</time>
                    <div>
                      <p>
                        <strong>{step.title}</strong>{" "}
                        {step.tactic && <span className="tag">{step.tactic}</span>}
                      </p>
                      <p className="muted">
                        <AssetName id={step.asset_id} />
                        <span>Risk {step.risk_score.toFixed(1)}</span>
                        {step.repeats > 1 && <span>Seen {step.repeats} times</span>}
                        <span>
                          {step.techniques.map((item) => item.id).join(", ")}
                        </span>
                      </p>
                      {step.link_score !== null ? (
                        <p>
                          Link strength {percent(step.link_score)}:{" "}
                          {step.reasons.map((reason) => reason.detail).join("; ")}
                        </p>
                      ) : (
                        <p className="muted">No clear link to an earlier step.</p>
                      )}
                      {step.possible_path.length > 0 && (
                        <p className="muted">
                          Possible path:{" "}
                          {step.possible_path
                            .map((edge) => words(edge.relation).toLowerCase())
                            .join(", then ")}
                        </p>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            </>
          )}
        </Loaded>
      </Panel>
    </Page>
  );
}

function Reports({ incidentId }: { incidentId?: string }) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const reports = usePoll<Report[]>(
    incidentId ? `/reports?incident_id=${encodeURIComponent(incidentId)}` : "/reports",
    60,
  );
  return (
    <>
      <Loaded
        state={reports}
        empty="No reports yet. They're created automatically after medium, high or critical incidents end."
      >
        {(items) => (
          <ul className="item-list">
            {items.map((report) => (
              <li key={report.id}>
                <p>
                  {!incidentId && <SeverityBadge severity={report.severity} />}{" "}
                  {incidentId ? dateTime(report.created_at) : report.title}{" "}
                  {report.simulated && <SimulatedTag />}
                </p>
                {!incidentId && <p className="muted">{dateTime(report.created_at)}</p>}
                <Button
                  disabled={busy}
                  onClick={() =>
                    void run(() =>
                      download(`/reports/${report.id}/download`, "incident-report.md"),
                    )
                  }
                >
                  Download report
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      {incidentId && can("analyze") && (
        <Button
          disabled={busy}
          onClick={() =>
            void run(async () => {
              await post(`/reports/incidents/${encodeURIComponent(incidentId)}`);
              reports.refresh();
            })
          }
        >
          Create report now
        </Button>
      )}
      {error && <Notice error>{error}</Notice>}
    </>
  );
}

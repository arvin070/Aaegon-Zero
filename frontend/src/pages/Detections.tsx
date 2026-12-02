import { useState } from "react";
import { Review } from "../Review";
import { usePoll } from "../hooks";
import type { AlertPage, Cursor, Detection, SecurityEvent, Severity } from "../types";
import {
  AssetName,
  Button,
  Facts,
  Loaded,
  Page,
  Panel,
  SeverityBadge,
  Table,
  dateTime,
  percent,
  words,
} from "../ui";

type Method = "all" | Detection["method"];

const METHODS: [Method, string][] = [
  ["all", "All"],
  ["conventional", "Conventional"],
  ["ai", "AI-related"],
];

export default function Detections() {
  const [method, setMethod] = useState<Method>("all");
  const [minimum, setMinimum] = useState<Severity>("low");
  const [cursor, setCursor] = useState<Cursor | null>(null);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);

  const query = new URLSearchParams({ min_severity: minimum, limit: "100" });
  if (cursor) {
    query.set("before_time", cursor.before_time);
    query.set("before_id", cursor.before_id);
  }
  const alerts = usePoll<AlertPage>(`/alerts?${query.toString()}`, cursor ? 300 : 20);

  return (
    <Page
      title="Detections"
      summary="Alerts from rules, behaviour models and AI-related checks, and what led to each one."
    >
      <Panel
        title="Alerts"
        wide
        actions={
          <>
            <div className="choice" role="group" aria-label="Type of detection">
              {METHODS.map(([value, label]) => (
                <Button
                  key={value}
                  aria-pressed={method === value}
                  onClick={() => setMethod(value)}
                >
                  {label}
                </Button>
              ))}
            </div>
            <label className="inline">
              Show
              <select
                value={minimum}
                onChange={(event) => {
                  setMinimum(event.target.value as Severity);
                  setCursor(null);
                }}
              >
                <option value="info">All severities</option>
                <option value="low">Low and above</option>
                <option value="medium">Medium and above</option>
                <option value="high">High and above</option>
              </select>
            </label>
          </>
        }
      >
        <Loaded state={alerts}>
          {(data) => {
            const shown = data.alerts.filter(
              (item) => method === "all" || item.event.payload.method === method,
            );
            return (
              <>
                {shown.length === 0 ? (
                  <p className="muted">
                    No alerts on this page match.
                    {data.next && " There may be some on older pages."}
                  </p>
                ) : (
                  <Table
                    label="Alerts"
                    headings={["Severity", "Alert", "Device or application", "Detector", "Time"]}
                  >
                    {shown.map((item) => {
                      const detection = item.event.payload as Detection;
                      return (
                        <tr key={item.event.event_id}>
                          <td>
                            <SeverityBadge severity={item.event.severity} />
                          </td>
                          <td>
                            <button
                              type="button"
                              className="text-button"
                              aria-pressed={
                                selected?.event.event_id === item.event.event_id
                              }
                              onClick={() => setSelected(item)}
                            >
                              {detection.title}
                            </button>
                          </td>
                          <td>
                            <AssetName id={item.event.asset_id} />
                          </td>
                          <td>{detection.detector}</td>
                          <td>{dateTime(item.event_time)}</td>
                        </tr>
                      );
                    })}
                  </Table>
                )}
                <div className="actions">
                  {cursor && (
                    <Button onClick={() => setCursor(null)}>Show newest alerts</Button>
                  )}
                  {data.next && (
                    <Button onClick={() => setCursor(data.next)}>Show older alerts</Button>
                  )}
                </div>
              </>
            );
          }}
        </Loaded>
      </Panel>
      {selected ? (
        <AlertDetail key={selected.event.event_id} alert={selected} />
      ) : (
        <Panel title="Alert details" wide>
          <p className="muted">Choose an alert to see why it was raised.</p>
        </Panel>
      )}
    </Page>
  );
}

function AlertDetail({ alert }: { alert: SecurityEvent }) {
  const detection = alert.event.payload as Detection;
  const scores = detection.ai_scores;
  return (
    <>
      <Panel title={detection.title}>
        <p>{detection.description}</p>
        <Facts
          items={[
            ["Severity", <SeverityBadge severity={alert.event.severity} />],
            ["Risk", `${detection.risk_score.toFixed(1)} out of 100`],
            ["Evidence strength", percent(detection.confidence)],
            ["Category", words(detection.category)],
            ["MITRE techniques", detection.technique_ids.join(", ") || "None"],
            ["Related events", detection.evidence_event_ids.length],
          ]}
        />
        <p className="muted">
          Evidence strength isn't the chance that this is an attack.
        </p>
        <h3>Review</h3>
        <Review subject="alert" id={alert.event.event_id} />
      </Panel>
      <Panel title="Why it was raised">
        <Table label="Reasons for this alert" headings={["Reason", "Points", "Details"]}>
          {detection.explanations.map((item) => (
            <tr key={item.name}>
              <td>{item.name}</td>
              <td>{item.contribution.toFixed(1)}</td>
              <td>{item.detail}</td>
            </tr>
          ))}
        </Table>
        {scores && (
          <>
            <h3>AI-related scores</h3>
            <Facts
              items={[
                ["Evidence of harm", percent(scores.maliciousness)],
                [
                  "Looks automated",
                  scores.automation_likelihood === null
                    ? "Not enough activity"
                    : percent(scores.automation_likelihood),
                ],
                ["AI authorship", words(scores.authorship.status)],
              ]}
            />
            <p className="muted">
              These scores are separate. Automation or AI authorship alone isn't evidence
              of harm, and authorship can't be used to judge a person.
            </p>
          </>
        )}
      </Panel>
    </>
  );
}

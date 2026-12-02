import { post } from "../api";
import { DriftChart } from "../charts";
import { usePoll } from "../hooks";
import { useSession } from "../session";
import type { DriftReport, Model, Promotion, TrainingRun } from "../types";
import {
  Button,
  Check,
  Facts,
  Loaded,
  Notice,
  Page,
  Panel,
  Table,
  dateTime,
  percent,
  useReason,
  words,
} from "../ui";

const DRIFT = {
  insufficient: "Not enough data yet",
  stable: "Stable",
  moderate: "Some change",
  significant: "Significant change",
};

function rate(value: number | undefined): string {
  return value === undefined ? "No data" : `${(value * 100).toFixed(2)}%`;
}

export default function Models() {
  return (
    <Page
      title="Models"
      summary="New models stay off until an admin approves them. The rules keep working without them."
    >
      <Versions />
      <Drift />
      <Training />
    </Page>
  );
}

function Versions() {
  const { can } = useSession();
  const models = usePoll<Model[]>("/learning/models", 60);
  const promotions = usePoll<Promotion[]>("/learning/promotions", 60);
  const [ask, dialog] = useReason();

  function promote(model: Model, rollback: boolean) {
    const verb = rollback ? "Roll back to" : "Approve";
    ask({
      title: `${verb} ${words(model.name)}, version ${model.version}`,
      details: (
        <>
          <Facts
            items={[
              ["Model", `${words(model.family)}: ${words(model.name)}`],
              ["Created", dateTime(model.created_at)],
              ["Model code", model.manifest_hash.slice(0, 12)],
            ]}
          />
          <p>
            This version will replace the active one. If its files have changed since
            you reviewed it, this is refused.
          </p>
        </>
      ),
      confirm: rollback ? "Roll back" : "Approve and turn on",
      run: async (reason) => {
        await post("/learning/promotions", {
          family: model.family,
          name: model.name,
          version: model.version,
          manifest_hash: model.manifest_hash,
          reason,
        });
        models.refresh();
        promotions.refresh();
      },
    });
  }

  return (
    <Panel title="Model versions" wide>
      <Loaded
        state={models}
        empty="There are no trained models yet. Detection uses its rules until there are."
      >
        {(items) => (
          <Table
            label="Model versions"
            headings={["Model", "Version", "Status", "Checks", "Results", "Change"]}
          >
            {items.map((model) => {
              const active = items.find(
                (item) =>
                  item.active && item.family === model.family && item.name === model.name,
              );
              // Versions are UTC timestamps, so they sort by age.
              const older = active !== undefined && model.version < active.version;
              return (
                <tr key={`${model.family}:${model.name}:${model.version}`}>
                  <td>
                    {words(model.name)}
                    <p className="muted">{words(model.family)}</p>
                  </td>
                  <td>
                    {model.version}
                    <p className="muted">{dateTime(model.created_at)}</p>
                  </td>
                  <td>
                    {model.active ? <span className="tag">Active</span> : "Inactive"}
                  </td>
                  <td>
                    <Check ok={model.checks_passed}>
                      {model.checks_passed ? "Passed" : "Failed"}
                    </Check>
                  </td>
                  <td>
                    <details>
                      <summary>Show results</summary>
                      <Facts
                        items={[
                          ...Object.entries(model.metrics).map(
                            ([name, value]): [string, string] => [
                              words(name),
                              String(Number(value.toFixed(4))),
                            ],
                          ),
                          ...Object.entries(model.training).map(
                            ([name, value]): [string, string] => [
                              `Training: ${words(name).toLowerCase()}`,
                              String(value),
                            ],
                          ),
                        ]}
                      />
                    </details>
                  </td>
                  <td>
                    {can("admin") && model.checks_passed && !model.active && (
                      <Button onClick={() => promote(model, older)}>
                        {older ? "Roll back" : "Review and approve"}
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </Table>
        )}
      </Loaded>
      <p className="muted">
        Passing the checks doesn't prove a model is accurate on your systems. Look at
        its results and training data before you approve it.
      </p>
      <h3>Approval history</h3>
      <Loaded state={promotions} empty="No models have been approved.">
        {(items) => (
          <ul className="item-list scroll">
            {items.map((item) => (
              <li key={item.id}>
                <p>
                  {words(item.name)}: {item.previous_version ?? "none"} to {item.version}
                </p>
                <p className="muted">
                  <span>{dateTime(item.created_at)}</span>
                  <span>{item.reason}</span>
                </p>
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      {dialog}
    </Panel>
  );
}

function Drift() {
  const reports = usePoll<DriftReport[]>("/learning/drift?limit=1", 300);
  return (
    <Panel title="Changes in activity" wide>
      <Loaded
        state={reports}
        empty="Not checked yet. This needs activity from before and after training."
      >
        {([report]) => {
          if (!report) return null;
          const { features, models, alert_quality: quality } = report.result;
          return (
            <>
              <Facts
                items={[
                  ["Result", DRIFT[report.status]],
                  ["Checked", dateTime(report.created_at)],
                  [
                    "Activity windows compared",
                    `${report.result.recent_windows} recent, ${report.result.reference_windows} earlier`,
                  ],
                ]}
              />
              {Object.keys(features).length > 0 && <DriftChart features={features} />}
              {models.length > 0 && (
                <>
                  <h3>How often models raise alerts</h3>
                  <Table
                    label="How often models raise alerts"
                    headings={["Model", "Before", "Now", "Result"]}
                  >
                    {models.map((item) => (
                      <tr key={item.name}>
                        <td>{words(item.name)}</td>
                        <td>{rate(item.reference_alert_rate)}</td>
                        <td>{rate(item.recent_alert_rate)}</td>
                        <td>
                          {item.error ?? (
                            <Check ok={!item.drifted}>
                              {item.drifted ? "Changed" : "Stable"}
                            </Check>
                          )}
                        </td>
                      </tr>
                    ))}
                  </Table>
                </>
              )}
              {quality.length > 0 && (
                <>
                  <h3>False positives in reviewed alerts</h3>
                  <Table
                    label="False positives in reviewed alerts"
                    headings={["Detector", "Reviewed", "False positives", "Result"]}
                  >
                    {quality.map((item) => (
                      <tr key={item.detector}>
                        <td>{item.detector}</td>
                        <td>{item.reviewed}</td>
                        <td>{percent(item.false_positive_rate)}</td>
                        <td>
                          <Check ok={!item.needs_review}>
                            {item.needs_review ? "Check this detector" : "No action needed"}
                          </Check>
                        </td>
                      </tr>
                    ))}
                  </Table>
                </>
              )}
              <p className="muted">
                A change can be an attack or new normal activity. Find out which before
                you train on it.
              </p>
            </>
          );
        }}
      </Loaded>
    </Panel>
  );
}

function Training() {
  const { can } = useSession();
  const runs = usePoll<TrainingRun[]>("/learning/training", 20);
  const [ask, dialog] = useReason();

  function train() {
    ask({
      title: "Train new models",
      details: (
        <p>
          This uses recent activity, leaving out anything linked to threats. The new
          models stay off until an admin approves them.
        </p>
      ),
      confirm: "Start training",
      run: async (reason) => {
        await post("/learning/training", { reason });
        runs.refresh();
      },
    });
  }

  return (
    <Panel
      title="Training"
      wide
      actions={can("admin") && <Button onClick={train}>Train new models</Button>}
    >
      <Loaded state={runs} empty="No training has run yet.">
        {(items) => (
          <Table
            label="Training runs"
            headings={["Started", "Status", "Why", "Training data"]}
          >
            {items.map((run) => {
              const { provenance } = run;
              return (
                <tr key={run.id}>
                  <td>{dateTime(run.created_at)}</td>
                  <td>
                    {words(run.status)}
                    {run.error && <Notice error>{run.error}</Notice>}
                  </td>
                  <td>
                    {run.reason}
                    <p className="muted">Requested by {run.requested_by}</p>
                  </td>
                  <td>
                    {provenance.windows === undefined ? (
                      <span className="muted">Not recorded</span>
                    ) : (
                      <details>
                        <summary>{provenance.windows} activity windows</summary>
                        <Facts
                          items={[
                            ["From", dateTime(provenance.first_window)],
                            ["To", dateTime(provenance.last_window)],
                            [
                              "Reviewed false positives",
                              provenance.reviewed_false_positives ?? 0,
                            ],
                            ...Object.entries(provenance.excluded ?? {}).map(
                              ([name, count]): [string, number] => [
                                `Left out: ${words(name).toLowerCase()}`,
                                count,
                              ],
                            ),
                            [
                              "Data code",
                              provenance.sha256?.slice(0, 12) ?? "Not recorded",
                            ],
                          ]}
                        />
                      </details>
                    )}
                  </td>
                </tr>
              );
            })}
          </Table>
        )}
      </Loaded>
      {dialog}
    </Panel>
  );
}

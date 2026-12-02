import { useState } from "react";
import { GraphCanvas, type CanvasEdge, type CanvasNode } from "../GraphCanvas";
import { link, usePoll } from "../hooks";
import type {
  AccessState,
  AssetRisk,
  AttackPath,
  IncidentPrediction,
  PathList,
  PredictionStatus,
} from "../types";
import {
  AssetName,
  Button,
  Facts,
  Loaded,
  Notice,
  Page,
  Panel,
  SeverityBadge,
  Table,
  Warnings,
  dateTime,
  percent,
  percentRange,
  words,
} from "../ui";

function stateId(state: AccessState): string {
  return `${state.asset}/${state.level ?? "none"}`;
}

function stateName(state: AccessState): string {
  return state.level ? `${state.asset} (${state.level} access)` : "Internet";
}

function pathGraph(paths: AttackPath[]): { nodes: CanvasNode[]; edges: CanvasEdge[] } {
  const nodes = new Map<string, CanvasNode>();
  const edges = new Map<string, CanvasEdge>();
  for (const path of paths) {
    for (const step of path.steps) {
      for (const state of [step.source, step.target]) {
        nodes.set(stateId(state), {
          id: stateId(state),
          label: stateName(state),
          kind: state.level ? "asset" : "internet",
          risk: nodes.get(stateId(state))?.risk,
        });
      }
      const id = `${stateId(step.source)}>${stateId(step.target)}>${step.reference}`;
      edges.set(id, {
        id,
        source: stateId(step.source),
        target: stateId(step.target),
        label: step.reference,
        dashed: true,
      });
    }
    // Each target's outline shows the highest risk of the paths that reach it.
    const target = nodes.get(stateId(path.target));
    if (target) target.risk = Math.max(target.risk ?? 0, path.risk_score);
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

export default function Predictions() {
  const status = usePoll<PredictionStatus>("/predictions/status", 60);
  const incidents = usePoll<IncidentPrediction[]>("/predictions/incidents", 60);
  const assets = usePoll<AssetRisk[]>("/predictions/assets", 60);
  return (
    <Page
      title="Attack paths"
      summary="What could happen next. These are planning estimates, not events that have happened."
    >
      <Panel title="About these estimates" wide>
        <Loaded state={status}>
          {(data) => (
            <>
              <Warnings items={data.warnings} />
              <Facts
                items={[
                  ["Updated", dateTime(data.generated_at)],
                  ["Incidents learned from", data.learned_sequences],
                  [
                    "Model",
                    data.gnn_version ? "Baseline and temporal GNN" : "Baseline only",
                  ],
                ]}
              />
            </>
          )}
        </Loaded>
      </Panel>
      <Paths />
      <Panel title="Possible next stages">
        <Loaded
          state={incidents}
          empty="No active incident has a known attack stage."
        >
          {(items) =>
            items.map((item) => (
              <NextStages key={item.incident_id} prediction={item} />
            ))
          }
        </Loaded>
      </Panel>
      <Panel title="Devices at risk">
        <Loaded
          state={assets}
          empty="Add your devices to config/infrastructure.toml to see their risk."
        >
          {(items) => (
            <Table
              label="Devices at risk"
              headings={["Severity", "Device", "User access", "Admin access", "Risk"]}
            >
              {items.map((item) => (
                <tr key={item.asset_id}>
                  <td>
                    <SeverityBadge severity={item.severity} />
                  </td>
                  <td>
                    {item.name} <AssetName id={item.asset_id} />
                  </td>
                  <td>{percentRange(item.user_access)}</td>
                  <td>{percentRange(item.admin_access)}</td>
                  <td>{item.risk_score.toFixed(1)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Loaded>
        <p className="muted">
          These show the chance of access if your details and the assumptions are right.
        </p>
      </Panel>
    </Page>
  );
}

function Paths() {
  const [selected, setSelected] = useState<number | null>(null);
  const paths = usePoll<PathList>("/predictions/paths?k=10", 120);
  return (
    <Panel title="Possible attack paths" wide>
      <Loaded state={paths}>
        {(data) => {
          if (data.paths.length === 0) {
            return (
              <Notice>
                No paths were found. This doesn't mean you're safe: check that
                config/infrastructure.toml is complete.
              </Notice>
            );
          }
          const path = selected === null ? undefined : data.paths[selected];
          const graph = pathGraph(path ? [path] : data.paths);
          return (
            <>
              {!data.complete && (
                <Notice>The search reached its limit, so some paths may be missing.</Notice>
              )}
              <GraphCanvas
                directed
                label="Possible attack paths. The same steps are listed below."
                nodes={graph.nodes}
                edges={graph.edges}
              />
              <p className="muted">
                Dashed lines show possible steps. A target's outline colour shows its
                highest path risk.
              </p>
              <div className="choice" role="group" aria-label="Path to show">
                <Button
                  aria-pressed={path === undefined}
                  onClick={() => setSelected(null)}
                >
                  All paths
                </Button>
                {data.paths.map((item, index) => (
                  <Button
                    key={index}
                    aria-pressed={index === selected}
                    onClick={() => setSelected(index)}
                  >
                    Path {index + 1}: risk {item.risk_score.toFixed(1)}
                  </Button>
                ))}
              </div>
              {path ? (
                <>
                  <Facts
                    items={[
                      ["Starts from", path.start_reason],
                      ["Target", stateName(path.target)],
                      ["Likelihood", percentRange(path.likelihood)],
                      ["Data support", percent(path.confidence)],
                    ]}
                  />
                  <ol className="steps">
                    {path.steps.map((step, index) => (
                      <li key={index}>
                        <strong>{step.reference}</strong>: {words(step.kind)} to reach{" "}
                        {stateName(step.target)}, {percentRange(step.likelihood)}
                        <p className="muted">{step.reasons.join("; ")}</p>
                      </li>
                    ))}
                  </ol>
                </>
              ) : (
                <>
                  <h3>Most common weaknesses in these paths</h3>
                  <ul>
                    {data.common_steps.map((item) => (
                      <li key={item.reference}>
                        {item.reference}: in {item.path_count} of {data.paths.length}{" "}
                        paths
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </>
          );
        }}
      </Loaded>
    </Panel>
  );
}

function NextStages({ prediction }: { prediction: IncidentPrediction }) {
  return (
    <section className="subsection">
      <h3>
        <a href={link("incidents", prediction.incident_id)}>
          {prediction.observed_stages.join(", then ")}
        </a>{" "}
        <AssetName id={prediction.asset_id} />
      </h3>
      <Table
        label="Possible next stages"
        headings={["Possible next stage", `Chance in ${prediction.horizon_hours} hours`]}
      >
        {prediction.next_stages.slice(0, 5).map((item) => (
          <tr key={item.stage}>
            <td>{item.stage}</td>
            <td>{percentRange(item.probability)}</td>
          </tr>
        ))}
        <tr>
          <td>No new stage in that time</td>
          <td>{percent(prediction.no_new_stage)}</td>
        </tr>
      </Table>
      <details>
        <summary>Why, with data support of {percent(prediction.confidence)}</summary>
        <ul>
          {prediction.explanations.map((item) => (
            <li key={item.name}>{item.detail}</li>
          ))}
        </ul>
      </details>
    </section>
  );
}

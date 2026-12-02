import { useState, type FormEvent } from "react";
import { GraphCanvas, GraphLegend } from "../GraphCanvas";
import { post } from "../api";
import { RiskTimeline } from "../charts";
import { useAction, usePoll } from "../hooks";
import { useSession } from "../session";
import type { Simulation, SimulationSummary, Topology, TwinState } from "../types";
import {
  Button,
  Check,
  Facts,
  Loaded,
  Notice,
  Page,
  Panel,
  Table,
  Warnings,
  dateTime,
  percent,
  scoreRange,
  words,
} from "../ui";

function actionText(action: Record<string, string>): string {
  const details = Object.entries(action)
    .filter(([name]) => name !== "type")
    .map(([name, value]) => `${name} ${value}`);
  return `${words(action.type ?? "unknown")}: ${details.join(", ")}`;
}

export default function Twin() {
  const { can } = useSession();
  const [selected, setSelected] = useState<string | null>(null);
  const state = usePoll<TwinState>("/twin/state");
  const topology = usePoll<Topology>("/twin/topology", 60);
  const saved = usePoll<SimulationSummary[]>("/twin/simulations?limit=20", 60);

  return (
    <Page
      title="Digital twin"
      summary="Test attacks and defences on a model. Nothing here can change a real system."
    >
      <Panel title="Model of your systems" wide>
        <Loaded state={state}>
          {(data) => (
            <>
              <p>
                <Check ok={!data.stale}>
                  {data.stale ? "Out of date" : "Up to date"}
                </Check>{" "}
                <span className="muted">Last updated {dateTime(data.synced_at)}</span>
              </p>
              <Warnings items={data.warnings} />
              {data.undeclared_connections.length > 0 && (
                <Notice>
                  Some connections were seen but aren't in your infrastructure file:
                  <ul>
                    {data.undeclared_connections.slice(0, 10).map((item) => (
                      <li key={`${item.source}>${item.target}>${item.endpoint}`}>
                        {item.source} to {item.target} ({item.endpoint})
                      </li>
                    ))}
                  </ul>
                  {data.undeclared_connections.length > 10 &&
                    `And ${data.undeclared_connections.length - 10} more.`}
                </Notice>
              )}
            </>
          )}
        </Loaded>
        <Loaded state={topology}>
          {(data) => {
            const labels = new Map(data.nodes.map((node) => [node.id, node.label]));
            return (
              <>
                <GraphCanvas
                  label="Your modelled systems. The same connections are in the table below."
                  nodes={data.nodes}
                  edges={data.links.map((item, index) => ({
                    id: `link-${index}`,
                    source: item.source,
                    target: item.target,
                    label: item.detail || words(item.kind),
                    dashed: item.kind === "observed_connection",
                  }))}
                />
                <GraphLegend dashed="a connection that was seen" />
                <details>
                  <summary>Show as a table</summary>
                  <Table
                    label="Modelled connections"
                    headings={["From", "Connection", "To", "Details"]}
                  >
                    {data.links.map((item, index) => (
                      <tr key={index}>
                        <td>{labels.get(item.source)}</td>
                        <td>{words(item.kind)}</td>
                        <td>{labels.get(item.target)}</td>
                        <td>{item.detail}</td>
                      </tr>
                    ))}
                  </Table>
                </details>
              </>
            );
          }}
        </Loaded>
      </Panel>

      <Panel title="Run a simulation" simulated>
        {can("analyze") ? (
          <SimulationForm
            topology={topology.data}
            onDone={(id) => {
              setSelected(id);
              saved.refresh();
            }}
          />
        ) : (
          <p className="muted">Your role can view simulations but not run them.</p>
        )}
      </Panel>
      <Panel title="Saved simulations" simulated>
        <Loaded state={saved} empty="No simulations have been saved.">
          {(items) => (
            <ul className="item-list scroll">
              {items.map((item) => (
                <li key={item.id}>
                  <button
                    type="button"
                    className="text-button"
                    aria-pressed={item.id === selected}
                    onClick={() => setSelected(item.id)}
                  >
                    {dateTime(item.created_at)}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Loaded>
      </Panel>
      {selected && <Result key={selected} id={selected} />}
    </Page>
  );
}

function SimulationForm({
  topology,
  onDone,
}: {
  topology: Topology | null;
  onDone: (id: string) => void;
}) {
  const { busy, error, run } = useAction();
  const assets = topology?.nodes.filter((node) => node.kind === "asset") ?? [];

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const number = (name: string) => Number(form.get(name));
    const start = String(form.get("start"));
    const starts =
      start === ""
        ? []
        : start === "internet"
          ? [{ asset: "internet" }]
          : [{ asset: start.replace(/^asset:/, ""), level: "user" }];
    void run(async () => {
      const result = await post<Simulation>("/twin/simulations", {
        scenario: { horizon_hours: number("hours"), starts },
        generate: {
          count: 5,
          max_actions: number("actions"),
          max_disruption: number("disruption"),
        },
      });
      onDone(result.id);
    });
  }

  return (
    <form className="filters" onSubmit={submit}>
      <label>
        Attack starts from
        <select name="start" defaultValue="">
          <option value="">Current alerts and internet exposure</option>
          <option value="internet">The internet</option>
          {assets.map((asset) => (
            <option key={asset.id} value={asset.id}>
              User access on {asset.label}
            </option>
          ))}
        </select>
      </label>
      <label>
        Hours to simulate
        <input name="hours" type="number" min={1} max={168} defaultValue={24} required />
      </label>
      <label>
        Most defences to combine
        <input name="actions" type="number" min={1} max={3} defaultValue={2} required />
      </label>
      <label>
        Highest disruption (0 to 100)
        <input
          name="disruption"
          type="number"
          min={0}
          max={100}
          defaultValue={60}
          required
        />
      </label>
      <Button type="submit" primary disabled={busy}>
        {busy ? "Simulating…" : "Run simulation"}
      </Button>
      {busy && <p className="muted">Large models can take a few minutes.</p>}
      {error && <Notice error>{error}</Notice>}
    </form>
  );
}

function Result({ id }: { id: string }) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const [matches, setMatches] = useState<boolean | null>(null);
  const simulation = usePoll<Simulation>(`/twin/simulations/${id}`, 3600);

  return (
    <Loaded state={simulation}>
      {({ result, created_at: created }) => (
        <>
          <Panel
            title="If nothing changes"
            simulated
            actions={
              can("analyze") && (
                <Button
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      const replay = await post<{ matches: boolean }>(
                        `/twin/simulations/${id}/replay`,
                      );
                      setMatches(replay.matches);
                    })
                  }
                >
                  {busy ? "Replaying…" : "Replay"}
                </Button>
              )
            }
          >
            <p className="muted">Simulated {dateTime(created)}</p>
            {error && <Notice error>{error}</Notice>}
            {matches !== null && (
              <Check ok={matches}>
                {matches
                  ? "The replay gave exactly the same result"
                  : "The replay was different. The software or processor may have changed"}
              </Check>
            )}
            <Facts
              items={[
                ["Risk", scoreRange(result.baseline.risk)],
                [
                  "Average devices reached",
                  result.baseline.expected_assets_reached.toFixed(1),
                ],
                [
                  "Chance of reaching a high or critical device",
                  percent(result.baseline.key_asset_access),
                ],
                ["Chance of detection", percent(result.baseline.detection)],
              ]}
            />
            <RiskTimeline points={result.timeline} />
          </Panel>
          <Panel title="One typical run" simulated>
            {result.example_run.length === 0 ? (
              <p className="muted">The attacker gained no new access in any run.</p>
            ) : (
              <ol className="timeline">
                {result.example_run.map((event, index) => (
                  <li key={index}>
                    <span>{event.hour} h</span>
                    <div>
                      <p>
                        <strong>{words(event.type)}</strong>
                        {event.asset_id &&
                          `: ${event.asset_id}${event.level ? ` (${event.level})` : ""}`}
                      </p>
                      <p className="muted">{event.detail}</p>
                    </div>
                  </li>
                ))}
              </ol>
            )}
            <p className="muted">This is an example, not a forecast.</p>
          </Panel>
          <Panel title="Defences compared with no change" simulated wide>
            <Warnings items={result.warnings} />
            {!result.complete && (
              <Notice>The search reached its limit and may have missed some options.</Notice>
            )}
            {result.strategies.length === 0 ? (
              <p className="muted">No defences matched these limits.</p>
            ) : (
              <Table
                label="Defences, with the recommended ones first"
                headings={[
                  "Rank",
                  "Defences",
                  "Risk left",
                  "Risk reduction",
                  "Disruption",
                  "Score",
                  "Result",
                ]}
              >
                {result.strategies.map((strategy) => (
                  <tr key={strategy.rank}>
                    <td>{strategy.rank}</td>
                    <td>
                      <ul>
                        {strategy.actions.map((action) => (
                          <li key={actionText(action)}>{actionText(action)}</li>
                        ))}
                      </ul>
                    </td>
                    <td>{scoreRange(strategy.residual_risk)}</td>
                    <td>{scoreRange(strategy.risk_reduction)}</td>
                    <td>{strategy.disruption.score.toFixed(1)}</td>
                    <td>{strategy.score.toFixed(1)}</td>
                    <td>
                      <Check ok={strategy.recommended}>
                        {strategy.recommended ? "Recommended" : "No clear benefit"}
                      </Check>
                    </td>
                  </tr>
                ))}
              </Table>
            )}
            <p className="muted">
              Recommended means better under these assumptions. It doesn't mean safe to
              apply. Review and approve any real change separately.
            </p>
          </Panel>
        </>
      )}
    </Loaded>
  );
}

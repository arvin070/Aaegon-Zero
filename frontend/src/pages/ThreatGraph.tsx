import { useState, type FormEvent } from "react";
import { GraphCanvas, GraphLegend } from "../GraphCanvas";
import { link, usePoll, useRoute } from "../hooks";
import type { GraphNode, NodePage, Subgraph } from "../types";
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
  dateTime,
  riskSeverity,
  words,
} from "../ui";

const KINDS = [
  "device",
  "user",
  "process",
  "file",
  "ip",
  "application",
  "alert",
  "decoy",
];

export default function ThreatGraph() {
  const [, center] = useRoute();
  const [query, setQuery] = useState("limit=50");
  const nodes = usePoll<NodePage>(`/graph/nodes?${query}`, 60);

  function search(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const next = new URLSearchParams({ limit: "50" });
    for (const name of ["text", "kind", "min_risk"]) {
      const value = String(form.get(name) ?? "").trim();
      if (value) next.set(name, value);
    }
    setQuery(next.toString());
  }

  return (
    <Page
      title="Threat graph"
      summary="How recent devices, accounts, processes, addresses and alerts are connected. High risk means check it first, not that it's compromised."
    >
      <Panel title="Find something">
        <form className="filters" onSubmit={search}>
          <label>
            Name contains
            <input name="text" maxLength={256} />
          </label>
          <label>
            Type
            <select name="kind" defaultValue="">
              <option value="">Any</option>
              {KINDS.map((kind) => (
                <option key={kind} value={kind}>
                  {kind === "ip" ? "IP address" : words(kind)}
                </option>
              ))}
            </select>
          </label>
          <label>
            Lowest risk
            <input name="min_risk" type="number" min={0} max={100} />
          </label>
          <Button type="submit" primary>
            Search
          </Button>
        </form>
        <Loaded state={nodes}>
          {(data) =>
            data.nodes.length === 0 ? (
              <p className="muted">Nothing in the current time window matches.</p>
            ) : (
              <>
                <ul className="item-list scroll">
                  {data.nodes.map((node) => (
                    <li key={node.id}>
                      <a
                        href={link("graph", node.id)}
                        aria-current={node.id === center ? "true" : undefined}
                      >
                        {node.label}
                      </a>
                      <p className="muted">
                        <SeverityBadge severity={riskSeverity(node.risk_score)} />
                        <span>{words(node.kind)}</span>
                        {node.asset_id && <AssetName id={node.asset_id} />}
                      </p>
                    </li>
                  ))}
                </ul>
                {data.truncated && (
                  <p className="muted">Only the first 50 matches are shown.</p>
                )}
              </>
            )
          }
        </Loaded>
      </Panel>
      {center ? (
        <Neighborhood key={center} center={center} />
      ) : (
        <Panel title="Connections">
          <p className="muted">Choose an item to see what it's connected to.</p>
        </Panel>
      )}
    </Page>
  );
}

function Neighborhood({ center }: { center: string }) {
  const [depth, setDepth] = useState(1);
  const [selected, setSelected] = useState(center);
  const graph = usePoll<Subgraph>(
    `/graph/nodes/${encodeURIComponent(center)}/neighborhood?depth=${depth}&limit=150`,
    60,
  );
  const node = graph.data?.nodes.find((item) => item.id === selected);
  const labels = new Map(graph.data?.nodes.map((item) => [item.id, item.label]));

  return (
    <>
      <Panel
        title="Connections"
        actions={
          <label className="inline">
            Steps away
            <select
              value={depth}
              onChange={(event) => setDepth(Number(event.target.value))}
            >
              <option value={1}>1</option>
              <option value={2}>2</option>
              <option value={3}>3</option>
            </select>
          </label>
        }
      >
        <Loaded state={graph}>
          {(data) => (
            <>
              {data.truncated && (
                <Notice>There are too many connections, so some aren't shown.</Notice>
              )}
              <GraphCanvas
                label="Connections. The same relationships are in the table below."
                nodes={data.nodes.map((item) => ({
                  id: item.id,
                  label: item.label,
                  kind: item.kind,
                  risk: item.risk_score,
                }))}
                edges={data.edges.map((edge) => ({
                  id: edge.id,
                  source: edge.source,
                  target: edge.target,
                  label: words(edge.relation),
                }))}
                onSelect={setSelected}
              />
              <GraphLegend />
            </>
          )}
        </Loaded>
      </Panel>
      {node && <NodeDetails node={node} center={center} />}
      <Panel title="Relationships" wide>
        <Loaded state={graph}>
          {(data) =>
            data.edges.length === 0 ? (
              <p className="muted">No relationships in this time window.</p>
            ) : (
              <Table
                label="Relationships"
                headings={["From", "Relationship", "To", "Times seen", "Last seen"]}
              >
                {data.edges.map((edge) => (
                  <tr key={edge.id}>
                    <td>{labels.get(edge.source)}</td>
                    <td>
                      {words(edge.relation)} {edge.qualifier && `(${edge.qualifier})`}
                    </td>
                    <td>{labels.get(edge.target)}</td>
                    <td>{edge.count}</td>
                    <td>{dateTime(edge.last_seen)}</td>
                  </tr>
                ))}
              </Table>
            )
          }
        </Loaded>
      </Panel>
    </>
  );
}

function NodeDetails({ node, center }: { node: GraphNode; center: string }) {
  return (
    <Panel
      title={node.label}
      wide
      actions={
        node.id !== center && (
          <a href={link("graph", node.id)}>Show this item's connections</a>
        )
      }
    >
      <Facts
        items={[
          ["Type", words(node.kind)],
          ["Risk", `${node.risk_score.toFixed(1)} out of 100`],
          ["First seen", dateTime(node.first_seen)],
          ["Last seen", dateTime(node.last_seen)],
          ...Object.entries(node.attributes).map(([name, value]): [string, string] => [
            words(name),
            typeof value === "string" ? value : JSON.stringify(value),
          ]),
        ]}
      />
    </Panel>
  );
}

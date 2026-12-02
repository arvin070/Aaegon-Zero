import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";
import type { Severity } from "./types";
import { riskSeverity } from "./ui";

export interface CanvasNode {
  id: string;
  label: string;
  kind: string;
  risk?: number;
}

export interface CanvasEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  /** Observed or only possible, rather than listed in your infrastructure file. */
  dashed?: boolean;
}

// Shape shows the type of item and the outline shows its risk. There are too many types
// to tell apart reliably by colour.
const SHAPES: Record<string, string> = {
  device: "round-rectangle",
  asset: "round-rectangle",
  user: "ellipse",
  identity: "ellipse",
  process: "hexagon",
  service: "hexagon",
  file: "rectangle",
  ip: "diamond",
  internet: "diamond",
  application: "octagon",
  alert: "triangle",
  decoy: "star",
};
const OUTLINES: Record<Severity, string> = {
  critical: "#d03b3b",
  high: "#ec835a",
  medium: "#fab219",
  low: "#898781",
  info: "#52514e",
};

const TEXT = {
  "text-outline-color": "#1a1a19",
  "text-outline-width": 2,
} as const;

// Cytoscape's types do not cover values read from data(), so this is cast below.
const STYLE: object[] = [
  {
    selector: "node",
    style: {
      ...TEXT,
      shape: "data(shape)",
      label: "data(label)",
      width: 34,
      height: 34,
      "background-color": "#383835",
      "border-color": "data(outline)",
      "border-width": 3,
      color: "#f0efec",
      "font-size": 11,
      "text-valign": "bottom",
      "text-margin-y": 5,
      "text-max-width": "130px",
      "text-wrap": "ellipsis",
    },
  },
  { selector: "node:selected", style: { "background-color": "#3987e5" } },
  {
    selector: "edge",
    style: {
      ...TEXT,
      label: "data(label)",
      width: 1.5,
      "line-color": "#6b6a65",
      "target-arrow-color": "#6b6a65",
      "target-arrow-shape": "triangle",
      "curve-style": "bezier",
      color: "#c3c2b7",
      "font-size": 9,
      "text-rotation": "autorotate",
      "min-zoomed-font-size": 8,
    },
  },
  { selector: "edge[?dashed]", style: { "line-style": "dashed" } },
];

function shorten(text: string): string {
  return text.length > 48 ? `${text.slice(0, 47)}…` : text;
}

/** Pages that use this also show the same items as text or a table. */
export function GraphCanvas({
  label,
  nodes,
  edges,
  directed = false,
  onSelect,
}: {
  label: string;
  nodes: CanvasNode[];
  edges: CanvasEdge[];
  /** Lay it out in steps, from start to target. */
  directed?: boolean;
  onSelect?: (id: string) => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  const select = useRef(onSelect);
  useEffect(() => {
    select.current = onSelect;
  }, [onSelect]);

  // Regular updates often return the same graph. Redrawing it would lose the user's
  // position, so compare what is shown instead of the objects.
  const content = JSON.stringify({ nodes, edges, directed });

  useEffect(() => {
    if (!container.current) return;
    const graph = JSON.parse(content) as {
      nodes: CanvasNode[];
      edges: CanvasEdge[];
      directed: boolean;
    };
    const known = new Set(graph.nodes.map((node) => node.id));
    const canvas = cytoscape({
      container: container.current,
      elements: [
        ...graph.nodes.map((node) => ({
          data: {
            id: node.id,
            label: shorten(node.label),
            shape: SHAPES[node.kind] ?? "ellipse",
            outline: OUTLINES[riskSeverity(node.risk ?? 0)],
          },
        })),
        ...graph.edges
          .filter((edge) => known.has(edge.source) && known.has(edge.target))
          .map((edge) => ({
            data: { ...edge, label: shorten(edge.label), dashed: edge.dashed ?? false },
          })),
      ],
      style: STYLE as cytoscape.StylesheetJson,
      layout: graph.directed
        ? { name: "breadthfirst", directed: true, spacingFactor: 1.2, animate: false }
        : { name: "cose", animate: false, nodeRepulsion: () => 9000 },
      minZoom: 0.2,
      maxZoom: 3,
    });
    canvas.on("tap", "node", (event) => {
      select.current?.(String(event.target.id()));
    });
    return () => canvas.destroy();
  }, [content]);

  return <div ref={container} className="graph" role="img" aria-label={label} />;
}

const LEGEND: [string, string][] = [
  ["▢", "Device"],
  ["○", "Account"],
  ["⬡", "Process or service"],
  ["▭", "File"],
  ["◇", "Address or internet"],
  ["⯃", "Application"],
  ["△", "Alert"],
  ["☆", "Decoy"],
];

export function GraphLegend({ dashed }: { dashed?: string }) {
  return (
    <p className="graph-legend">
      {LEGEND.map(([shape, name]) => (
        <span key={name}>
          <span aria-hidden="true">{shape}</span> {name}
        </span>
      ))}
      <span>Outline colour: risk</span>
      {dashed && <span>Dashed line: {dashed}</span>}
    </p>
  );
}

import type { ReactElement } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AlertBucket, ResourcePoint, Severity } from "./types";
import { SEVERITIES, Table, words } from "./ui";

// These colours were chosen together for this dark background, to stay distinct for
// people with colour blindness. Do not change just one of them.
const SURFACE = "#1a1a19";
const GRID = "#2c2c2a";
const AXIS = "#898781";
const BLUE = "#3987e5";
const ORANGE = "#d95926";
const SEVERITY_COLOURS: Record<Severity, string> = {
  critical: "#d03b3b",
  high: "#ec835a",
  medium: "#fab219",
  low: "#898781",
  info: "#52514e",
};

const tooltip = {
  // Keep the order of the series. The default is alphabetical.
  itemSorter: () => 0,
  contentStyle: {
    background: "#252523",
    border: "1px solid #52514e",
    borderRadius: 4,
    color: "#f0efec",
  },
  itemStyle: { color: "#f0efec" },
  labelStyle: { color: "#c3c2b7" },
};
const axis = { stroke: AXIS, tick: { fill: AXIS, fontSize: 12 }, tickLine: false };

// Text stays a readable colour. The mark beside it shows the series colour.
const legendText = (value: string) => <span className="legend-text">{value}</span>;

const clock = (value: string | number) =>
  new Date(value).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

/** Every chart also has a table with the same data. */
function Chart({
  label,
  height = 240,
  headings,
  rows,
  children,
}: {
  label: string;
  height?: number;
  headings: string[];
  rows: (string | number)[][];
  children: ReactElement;
}) {
  return (
    <figure>
      <div role="img" aria-label={label} style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          {children}
        </ResponsiveContainer>
      </div>
      <details>
        <summary>Show as a table</summary>
        <Table label={label} headings={headings}>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((value, cell) => (
                <td key={cell}>{value}</td>
              ))}
            </tr>
          ))}
        </Table>
      </details>
    </figure>
  );
}

const HOUR = 3_600_000;

export function AlertChart({ buckets }: { buckets: AlertBucket[] }) {
  // Include hours without alerts, so quiet periods are visible.
  const latest = Math.floor(Date.now() / HOUR) * HOUR;
  const data = Array.from({ length: 24 }, (_, index) => ({
    time: latest - (23 - index) * HOUR,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  }));
  for (const bucket of buckets) {
    const hour = Math.floor(Date.parse(bucket.hour) / HOUR) * HOUR;
    const row = data.find((item) => item.time === hour);
    if (row) row[bucket.severity] += bucket.count;
  }
  return (
    <Chart
      label="Alerts each hour over the last 24 hours, by severity"
      headings={["Hour", ...SEVERITIES.map(words)]}
      rows={data.map((row) => [clock(row.time), ...SEVERITIES.map((name) => row[name])])}
    >
      <BarChart data={data} barCategoryGap={2}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="time" tickFormatter={clock} minTickGap={32} {...axis} />
        <YAxis allowDecimals={false} width={32} axisLine={false} {...axis} />
        <Tooltip
          {...tooltip}
          cursor={{ fill: GRID }}
          labelFormatter={(time) => clock(Number(time))}
        />
        <Legend formatter={legendText} itemSorter={null} />
        {/* Critical is at the bottom, so its bars share a baseline and compare easily. */}
        {SEVERITIES.map((name) => (
          <Bar
            key={name}
            dataKey={name}
            name={words(name)}
            stackId="alerts"
            fill={SEVERITY_COLOURS[name]}
            stroke={SURFACE}
            strokeWidth={1}
            isAnimationActive={false}
          />
        ))}
      </BarChart>
    </Chart>
  );
}

export function ResourceChart({ points }: { points: ResourcePoint[] }) {
  return (
    <Chart
      label="Processor and memory use over the last 6 hours"
      headings={["Time", "Processor", "Memory"]}
      rows={points.map((point) => [
        clock(point.time),
        `${point.cpu_percent.toFixed(1)}%`,
        `${point.memory_percent.toFixed(1)}%`,
      ])}
    >
      <LineChart data={points}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="time" tickFormatter={clock} minTickGap={40} {...axis} />
        <YAxis domain={[0, 100]} unit="%" width={48} axisLine={false} {...axis} />
        <Tooltip {...tooltip} labelFormatter={(time) => clock(String(time))} />
        <Legend formatter={legendText} itemSorter={null} />
        <Line
          dataKey="cpu_percent"
          name="Processor"
          unit="%"
          stroke={BLUE}
          strokeWidth={2}
          dot={false}
          isAnimationActive={false}
        />
        <Line
          dataKey="memory_percent"
          name="Memory"
          unit="%"
          stroke={ORANGE}
          strokeWidth={2}
          dot={false}
          isAnimationActive={false}
        />
      </LineChart>
    </Chart>
  );
}

export function DriftChart({ features }: { features: Record<string, number> }) {
  const data = Object.entries(features)
    .map(([name, value]) => ({ name: words(name), value }))
    .sort((a, b) => b.value - a.value);
  return (
    <Chart
      label="The eight features that changed most, with the limit for significant drift"
      height={300}
      headings={["Feature", "Change (PSI)"]}
      rows={data.map((item) => [item.name, item.value.toFixed(3)])}
    >
      <BarChart
        data={data.slice(0, 8)}
        layout="vertical"
        barSize={14}
        margin={{ top: 20, right: 12 }}
      >
        <CartesianGrid stroke={GRID} horizontal={false} />
        <XAxis
          type="number"
          domain={[0, (highest: number) => Math.max(0.3, highest)]}
          tickFormatter={(value: number) => value.toFixed(2)}
          {...axis}
        />
        <YAxis type="category" dataKey="name" width={160} axisLine={false} {...axis} />
        <Tooltip {...tooltip} cursor={{ fill: GRID }} />
        <ReferenceLine
          x={0.25}
          stroke="#c3c2b7"
          strokeDasharray="4 4"
          label={{ value: "Significant", fill: "#c3c2b7", fontSize: 12, position: "top" }}
        />
        <Bar
          dataKey="value"
          name="Change (PSI)"
          fill={BLUE}
          radius={[0, 4, 4, 0]}
          isAnimationActive={false}
        />
      </BarChart>
    </Chart>
  );
}

/** Dashed, because it is simulated. Charts of real activity use solid lines. */
export function RiskTimeline({ points }: { points: { hour: number; risk: number }[] }) {
  return (
    <Chart
      label="Simulated risk over time if nothing changes"
      height={220}
      headings={["Hour", "Simulated risk"]}
      rows={points.map((point) => [point.hour, point.risk.toFixed(1)])}
    >
      <LineChart data={points}>
        <CartesianGrid stroke={GRID} vertical={false} />
        <XAxis dataKey="hour" type="number" unit="h" domain={[0, "dataMax"]} {...axis} />
        <YAxis domain={[0, 100]} width={36} axisLine={false} {...axis} />
        <Tooltip {...tooltip} labelFormatter={(hour) => `Hour ${String(hour)}`} />
        <Line
          dataKey="risk"
          name="Simulated risk"
          stroke={BLUE}
          strokeWidth={2}
          strokeDasharray="6 4"
          dot={false}
          isAnimationActive={false}
        />
      </LineChart>
    </Chart>
  );
}

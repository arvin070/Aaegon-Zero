import { useState } from "react";
import { useLive } from "./live";
import type { Payload, SecurityEvent, Severity } from "./types";
import {
  AssetName,
  SEVERITIES,
  SeverityBadge,
  SimulatedTag,
  dateTime,
  words,
} from "./ui";

function text(payload: Payload, key: string): string {
  const value = payload[key];
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

/** Describe an event in plain text. React escapes it, so event data is never HTML. */
export function describe(payload: Payload): string {
  const value = (key: string) => text(payload, key);
  switch (payload.kind) {
    case "process":
      return `Process ${value("action")}: ${value("executable")}`;
    case "network":
      return `${words(value("direction"))} ${value("protocol").toUpperCase()}: ${value(
        "source_ip",
      )} to ${value("destination_ip")}, port ${value("destination_port") || "unknown"}`;
    case "file":
      return `File ${value("action")}: ${value("path")}`;
    case "authentication": {
      const source = value("source_ip");
      const result = value("outcome") === "success" ? "Signed in" : "Failed sign-in";
      return `${result}: ${value("username")}${source ? ` from ${source}` : ""}`;
    }
    case "system_log":
      return `${value("identifier")}: ${value("message") || "text withheld for privacy"}`;
    case "deception":
      return `${words(value("template"))} decoy: ${words(value("interaction"))}`;
    case "response":
      return `${words(value("action"))}: ${words(value("status"))}`;
    case "detection":
    case "prediction":
      return value("title");
    default:
      return words(payload.kind);
  }
}

/** Show when an event is not something that was observed. */
export function EventStatus({ payload }: { payload: Payload }) {
  if (payload.kind === "prediction") {
    return <span className="tag prediction-tag">Prediction</span>;
  }
  if (payload.kind === "response" && payload.mode === "dry_run") {
    return <SimulatedTag>Dry run</SimulatedTag>;
  }
  return null;
}

export function EventList({ events }: { events: SecurityEvent[] }) {
  return (
    <ul className="event-list">
      {events.map((item) => (
        <li key={`${item.event.asset_id}:${item.event.event_id}`}>
          <SeverityBadge severity={item.event.severity} />
          <div>
            <p>
              {describe(item.event.payload)} <EventStatus payload={item.event.payload} />
            </p>
            <p className="muted">
              <AssetName id={item.event.asset_id} /> <span>{dateTime(item.event_time)}</span>
            </p>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function LiveFeed({ kind, limit = 40 }: { kind?: string; limit?: number }) {
  const { events } = useLive();
  const [minimum, setMinimum] = useState<Severity>("info");
  const shown = events
    .filter(
      (item) =>
        (!kind || item.event.payload.kind === kind) &&
        SEVERITIES.indexOf(item.event.severity) <= SEVERITIES.indexOf(minimum),
    )
    .slice(0, limit);
  return (
    <>
      <label className="inline">
        Show
        <select
          value={minimum}
          onChange={(event) => setMinimum(event.target.value as Severity)}
        >
          <option value="info">All severities</option>
          <option value="medium">Medium and above</option>
          <option value="high">High and above</option>
        </select>
      </label>
      {shown.length === 0 ? (
        <p className="muted">No matching events in the last 24 hours.</p>
      ) : (
        <EventList events={shown} />
      )}
    </>
  );
}

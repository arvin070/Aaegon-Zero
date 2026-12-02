import { ResourceChart } from "../charts";
import { link, usePoll, useRoute } from "../hooks";
import type { Asset, ResourcePoint } from "../types";
import {
  AssetName,
  Check,
  Facts,
  Loaded,
  Notice,
  Page,
  Panel,
  Table,
  dateTime,
} from "../ui";

function duration(seconds: number): string {
  const hours = Math.floor(seconds / 3600);
  if (hours < 1) return `${Math.floor(seconds / 60)} minutes`;
  return hours < 48 ? `${hours} hours` : `${Math.floor(hours / 24)} days`;
}

function usage(value: number | undefined): string {
  return value === undefined ? "No data" : `${value.toFixed(1)}%`;
}

export default function Devices() {
  const [, selected] = useRoute();
  const assets = usePoll<Asset[]>("/assets", 15);
  return (
    <Page
      title="Devices"
      summary="Every device with an agent, whether it's connected, and how busy it is."
    >
      <Panel title="Inventory" wide>
        <Loaded
          state={assets}
          empty="No devices yet. Install the agent on a device you're authorized to monitor."
        >
          {(items) => (
            <Table
              label="Inventory"
              headings={[
                "Device",
                "Connection",
                "Processor",
                "Memory",
                "Alerts in 24 hours",
                "Last seen",
              ]}
            >
              {items.map((item) => (
                <tr key={item.asset_id}>
                  <td>
                    <a
                      href={link("devices", item.asset_id)}
                      aria-current={item.asset_id === selected ? "true" : undefined}
                    >
                      {item.heartbeat?.hostname ?? item.asset_id}
                    </a>
                    <p className="muted">
                      <AssetName id={item.asset_id} />
                    </p>
                  </td>
                  <td>
                    <Check ok={item.online}>{item.online ? "Online" : "Offline"}</Check>
                  </td>
                  <td>{usage(item.resources?.cpu_percent)}</td>
                  <td>{usage(item.resources?.memory_percent)}</td>
                  <td>{item.alerts_24h}</td>
                  <td>{dateTime(item.last_seen)}</td>
                </tr>
              ))}
            </Table>
          )}
        </Loaded>
      </Panel>
      {selected && (
        <Device
          key={selected}
          id={selected}
          asset={assets.data?.find((item) => item.asset_id === selected)}
        />
      )}
    </Page>
  );
}

function Device({ id, asset }: { id: string; asset: Asset | undefined }) {
  const history = usePoll<ResourcePoint[]>(
    `/assets/${encodeURIComponent(id)}/resources?hours=6`,
    60,
  );
  const heartbeat = asset?.heartbeat;
  const resources = asset?.resources;
  return (
    <>
      <Panel title={heartbeat?.hostname ?? id}>
        <AssetName id={id} />
        {heartbeat ? (
          <>
            {heartbeat.dropped_events > 0 && (
              <Notice>
                This agent has dropped {heartbeat.dropped_events} events, so some
                activity is missing.
              </Notice>
            )}
            <Facts
              items={[
                ["Operating system", heartbeat.operating_system],
                ["Kernel", heartbeat.kernel],
                ["Running for", duration(heartbeat.uptime_seconds)],
                ["Agent version", heartbeat.agent_version],
                ["Events waiting to send", heartbeat.buffered_events],
                ["Processes", resources?.process_count ?? "No data"],
              ]}
            />
          </>
        ) : (
          <p className="muted">This device hasn't sent its details recently.</p>
        )}
      </Panel>
      <Panel title="Busiest processes">
        {resources && resources.top_processes.length > 0 ? (
          <Table
            label="Busiest processes"
            headings={["Process", "ID", "Processor", "Memory"]}
          >
            {resources.top_processes.map((item) => (
              <tr key={item.pid}>
                <td>{item.name}</td>
                <td>{item.pid}</td>
                <td>{usage(item.cpu_percent)}</td>
                <td>{(item.memory_bytes / 1_048_576).toFixed(0)} MiB</td>
              </tr>
            ))}
          </Table>
        ) : (
          <p className="muted">No recent process data.</p>
        )}
      </Panel>
      <Panel title="Processor and memory, last 6 hours" wide>
        <Loaded state={history} empty="No readings in the last 6 hours.">
          {(points) => <ResourceChart points={points} />}
        </Loaded>
      </Panel>
    </>
  );
}

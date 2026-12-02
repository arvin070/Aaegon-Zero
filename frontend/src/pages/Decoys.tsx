import { useState, type FormEvent } from "react";
import { download, post } from "../api";
import { LiveFeed } from "../events";
import { useAction, usePoll } from "../hooks";
import { useSession } from "../session";
import type { Decoy, DecoySuggestion, DeceptionStatus } from "../types";
import {
  AssetName,
  Button,
  Check,
  Facts,
  Loaded,
  ModeTag,
  Notice,
  Page,
  Panel,
  SimulatedTag,
  Table,
  Warnings,
  dateTime,
  words,
} from "../ui";

const SERVICES = ["ssh", "http", "ftp", "telnet", "mysql", "redis"];
const FILES = ["ssh_access", "database_config", "ftp_backup", "web_login"];

// What can be done in each state. The service checks these too.
const ACTIONS: Record<string, [path: string, label: string][]> = {
  proposed: [
    ["approve", "Approve"],
    ["reject", "Reject"],
  ],
  simulated: [["retire", "Retire"]],
  approved: [["retire", "Retire"]],
  awaiting_placement: [
    ["confirm-placement", "I placed the file"],
    ["retire", "Retire"],
  ],
  active: [["retire", "Retire"]],
  removal_required: [["confirm-removal", "The file is not in place"]],
};

export default function Decoys() {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const status = usePoll<DeceptionStatus>("/decoys/status", 10);
  const decoys = usePoll<Decoy[]>("/decoys", 10);

  return (
    <Page
      title="Decoys"
      summary="Made-up services and files that reveal attackers. Each one needs approval."
    >
      <Panel
        title="Status"
        actions={
          can("respond") && (
            <Button
              danger
              disabled={busy}
              onClick={() => {
                if (
                  window.confirm("Reject every proposal and start removing every decoy?")
                ) {
                  void run(() => post("/decoys/retire-all")).then(decoys.refresh);
                }
              }}
            >
              Retire all decoys
            </Button>
          )
        }
      >
        <Loaded state={status}>
          {(data) => (
            <>
              <Warnings items={data.warnings} />
              <Facts
                items={[
                  ["Mode", <ModeTag mode={data.mode} />],
                  [
                    "Sensor",
                    <Check ok={data.sensor_online && data.sensor_in_sync}>
                      {!data.sensor_online
                        ? "Offline"
                        : data.sensor_in_sync
                          ? "Online and up to date"
                          : "Updating"}
                    </Check>,
                  ],
                  ["Running services", data.running_services.join(", ") || "None"],
                  ["Events dropped", data.events_dropped],
                ]}
              />
            </>
          )}
        </Loaded>
      </Panel>
      <Suggestions onDone={decoys.refresh} />

      <Panel title="All decoys" wide>
        {error && <Notice error>{error}</Notice>}
        <Loaded state={decoys} empty="There are no decoys yet.">
          {(items) => (
            <Table
              label="All decoys"
              headings={["Decoy", "Device", "Status", "Expires", "Actions"]}
            >
              {items.map((decoy) => (
                <tr key={decoy.id}>
                  <td>
                    {words(decoy.template)} {decoy.kind}
                    <p className="muted">{decoy.reasons.join("; ")}</p>
                  </td>
                  <td>
                    <AssetName id={decoy.asset_id} />
                    {decoy.placement === "manual" && (
                      <p className="muted">Placed by hand</p>
                    )}
                  </td>
                  <td>
                    {decoy.status === "simulated" ? (
                      <SimulatedTag>Not deployed</SimulatedTag>
                    ) : (
                      words(decoy.status)
                    )}
                    <p className="muted">{decoy.status_detail}</p>
                  </td>
                  <td>{decoy.expires_at ? dateTime(decoy.expires_at) : "Not set"}</td>
                  <td>
                    <DecoyActions decoy={decoy} busy={busy} run={run} onDone={decoys.refresh} />
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </Loaded>
      </Panel>
      <Panel title="Recent decoy activity" wide>
        <LiveFeed kind="deception" />
        <p className="muted">
          Passwords, commands and other submitted content are never shown or saved here.
          Authorized scans and backups can also cause activity.
        </p>
      </Panel>
    </Page>
  );
}

function DecoyActions({
  decoy,
  busy,
  run,
  onDone,
}: {
  decoy: Decoy;
  busy: boolean;
  run: (work: () => Promise<unknown>) => Promise<boolean>;
  onDone: () => void;
}) {
  const { can } = useSession();
  if (!can("respond")) return null;
  const canDownload =
    decoy.placement === "manual" &&
    decoy.kind === "file" &&
    (decoy.status === "awaiting_placement" || decoy.status === "active");
  return (
    <div className="actions">
      {canDownload && (
        <Button
          disabled={busy}
          onClick={() =>
            void run(() =>
              download(`/decoys/${decoy.id}/file`, decoy.filename ?? "file.txt"),
            )
          }
        >
          Download file
        </Button>
      )}
      {(ACTIONS[decoy.status] ?? []).map(([path, label]) => (
        <Button
          key={path}
          primary={path === "approve"}
          disabled={busy}
          onClick={() =>
            void run(() => post(`/decoys/${decoy.id}/${path}`)).then(onDone)
          }
        >
          {label}
        </Button>
      ))}
    </div>
  );
}

function Suggestions({ onDone }: { onDone: () => void }) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const [kind, setKind] = useState<Decoy["kind"]>("service");
  const suggestions = usePoll<DecoySuggestion[]>("/decoys/recommendations", 60);

  function propose(body: Record<string, unknown>) {
    void run(() => post("/decoys", body)).then((done) => {
      if (done) onDone();
    });
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    propose({ kind, template: form.get("template") });
  }

  return (
    <Panel title="Suggest and propose">
      <Loaded
        state={suggestions}
        empty="No suggestions. They use your attack paths and recent decoy activity."
      >
        {(items) => (
          <ul className="item-list">
            {items.slice(0, 5).map((item) => (
              <li key={`${item.kind}:${item.template}:${item.asset_id}`}>
                <p>
                  {words(item.template)} {item.kind} (priority {item.score.toFixed(1)}){" "}
                  <AssetName id={item.asset_id} />
                </p>
                <p className="muted">{item.reasons.join("; ")}</p>
                {can("analyze") && (
                  <Button
                    disabled={busy}
                    onClick={() =>
                      propose({
                        kind: item.kind,
                        template: item.template,
                        asset_id: item.asset_id,
                      })
                    }
                  >
                    Propose
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      {can("analyze") && (
        <form className="filters" onSubmit={submit}>
          <label>
            Decoy
            <select
              value={kind}
              onChange={(event) => setKind(event.target.value as Decoy["kind"])}
            >
              <option value="service">Service</option>
              <option value="file">File</option>
            </select>
          </label>
          <label>
            Type
            <select name="template" key={kind}>
              {(kind === "service" ? SERVICES : FILES).map((item) => (
                <option key={item} value={item}>
                  {words(item)}
                </option>
              ))}
            </select>
          </label>
          <Button type="submit" disabled={busy}>
            Propose on the sensor's device
          </Button>
        </form>
      )}
      {error && <Notice error>{error}</Notice>}
    </Panel>
  );
}

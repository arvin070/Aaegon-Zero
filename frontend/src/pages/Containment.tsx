import { useState, type FormEvent } from "react";
import { post } from "../api";
import { useAction, usePoll } from "../hooks";
import { useSession } from "../session";
import type { AuditEntry, ResponseAction, ResponseState } from "../types";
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
  dateTime,
  useReason,
  words,
} from "../ui";

const CAN_UNDO = new Set(["approved", "dispatched", "active"]);

function targetText(action: ResponseAction): string {
  const details = Object.entries(action.target)
    .filter(([name]) => name !== "type")
    .map(([name, value]) => `${words(name)}: ${String(value)}`);
  return details.join(", ") || "The whole device";
}

function ActionFacts({ action }: { action: ResponseAction }) {
  return (
    <Facts
      items={[
        ["Device", <AssetName id={action.asset_id} />],
        ["Target", targetText(action)],
        ["Time limit", `${Math.round(action.duration_seconds / 60)} minutes`],
        ["Mode", <ModeTag mode={action.mode} />],
      ]}
    />
  );
}

export default function Containment() {
  const status = usePoll<ResponseState>("/response/status", 10);
  const actions = usePoll<ResponseAction[]>("/response/actions?limit=100", 10);
  return (
    <Page
      title="Containment"
      summary="Review, approve and undo restrictions. Alerts and models can only suggest them."
    >
      <Status state={status} />
      <Waiting actions={actions} />
      <History actions={actions} />
      <Propose status={status.data} onDone={actions.refresh} />
      <Audit status={status} />
    </Page>
  );
}

type Polled<T> = ReturnType<typeof usePoll<T>>;

function Status({ state }: { state: Polled<ResponseState> }) {
  return (
    <Panel title="Status" wide>
      <Loaded state={state}>
        {(data) => (
          <>
            <Facts
              items={[
                ["Service mode", <ModeTag mode={data.mode} />],
                [
                  "Emergency stop",
                  data.emergency_stop ? `On: ${data.stop_reason}` : "Off",
                ],
                [
                  "Audit log",
                  <Check ok={data.audit_valid}>{data.audit_detail}</Check>,
                ],
              ]}
            />
            {data.enforcers.length === 0 ? (
              <p className="muted">
                No device has connected. Install the enforcer to use containment.
              </p>
            ) : (
              <Table
                label="Devices that can apply restrictions"
                headings={["Device", "Connection", "Device mode", "New actions", "Last seen"]}
              >
                {data.enforcers.map((item) => (
                  <tr key={item.asset_id}>
                    <td>
                      <AssetName id={item.asset_id} />
                    </td>
                    <td>
                      <Check ok={item.online}>{item.online ? "Online" : "Offline"}</Check>
                    </td>
                    <td>
                      <ModeTag mode={item.mode} />
                    </td>
                    <td>
                      <Check ok={item.ready}>
                        {item.ready ? "Accepted" : item.detail || "Blocked"}
                      </Check>
                    </td>
                    <td>{dateTime(item.last_seen)}</td>
                  </tr>
                ))}
              </Table>
            )}
            <p className="muted">
              An action is applied only if both the service and the device are set to
              enforce.
            </p>
          </>
        )}
      </Loaded>
    </Panel>
  );
}

function Waiting({ actions }: { actions: Polled<ResponseAction[]> }) {
  const { can } = useSession();
  const [ask, dialog] = useReason();

  function approve(action: ResponseAction) {
    const dryRun = action.mode === "dry_run";
    ask({
      title: `Approve: ${words(action.action)}`,
      details: (
        <>
          <ActionFacts action={action} />
          <p>
            {dryRun
              ? "The device will check this action but won't apply it."
              : "This can disrupt the device. The device will undo it when the time limit ends."}
          </p>
          <p className="muted">
            You're approving exactly what's shown here. If anything has changed, the
            approval is refused. Action code: {action.action_hash.slice(0, 12)}
          </p>
        </>
      ),
      confirm: dryRun ? "Approve dry run" : "Approve and apply",
      danger: !dryRun,
      run: async (reason) => {
        await post(`/response/actions/${action.id}/approve`, {
          action_hash: action.action_hash,
          reason,
        });
        actions.refresh();
      },
    });
  }

  function reject(action: ResponseAction) {
    ask({
      title: `Reject: ${words(action.action)}`,
      details: <ActionFacts action={action} />,
      confirm: "Reject",
      run: async (reason) => {
        await post(`/response/actions/${action.id}/reject`, { reason });
        actions.refresh();
      },
    });
  }

  return (
    <Panel title="Waiting for approval" wide>
      <Loaded state={actions}>
        {(items) => {
          const waiting = items.filter((item) => item.status === "proposed");
          if (waiting.length === 0) {
            return <p className="muted">No actions are waiting.</p>;
          }
          return (
            <div className="cards">
              {waiting.map((action) => (
                <article
                  key={action.id}
                  className={action.mode === "dry_run" ? "card simulated" : "card"}
                >
                  <h3>{words(action.action)}</h3>
                  <ActionFacts action={action} />
                  <p>
                    {action.source === "operator"
                      ? "Proposed by a person"
                      : `Suggested automatically (risk ${action.risk_score.toFixed(1)})`}
                  </p>
                  <ul>
                    {action.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                  <p className="muted">
                    Approvals needed: {action.required_approvals}. {action.detail}
                  </p>
                  {can("respond") ? (
                    <div className="actions">
                      <Button
                        danger={action.mode === "enforce"}
                        primary={action.mode === "dry_run"}
                        onClick={() => approve(action)}
                      >
                        Review and approve
                      </Button>
                      <Button onClick={() => reject(action)}>Reject</Button>
                    </div>
                  ) : (
                    <p className="muted">Your role can't approve or reject actions.</p>
                  )}
                </article>
              ))}
            </div>
          );
        }}
      </Loaded>
      {dialog}
    </Panel>
  );
}

function History({ actions }: { actions: Polled<ResponseAction[]> }) {
  const { can } = useSession();
  const [ask, dialog] = useReason();

  function undo(action: ResponseAction) {
    ask({
      title: `Undo: ${words(action.action)}`,
      details: (
        <>
          <ActionFacts action={action} />
          <p>If it hasn't been sent, it's cancelled. Otherwise the device undoes it.</p>
        </>
      ),
      confirm: "Undo",
      run: async (reason) => {
        await post(`/response/actions/${action.id}/rollback`, { reason });
        actions.refresh();
      },
    });
  }

  return (
    <Panel title="Approved and past actions" wide>
      <Loaded state={actions}>
        {(items) => {
          const shown = items.filter((item) => item.status !== "proposed");
          if (shown.length === 0) return <p className="muted">No actions yet.</p>;
          return (
            <Table
              label="Approved and past actions"
              headings={["Action", "Device", "Mode", "Status", "Ends", "Undo"]}
            >
              {shown.map((action) => (
                <tr key={action.id}>
                  <td>
                    {words(action.action)}
                    <p className="muted">{targetText(action)}</p>
                  </td>
                  <td>
                    <AssetName id={action.asset_id} />
                  </td>
                  <td>
                    <ModeTag mode={action.mode} />
                  </td>
                  <td>
                    {action.status === "simulated" ? (
                      <SimulatedTag>Checked, not applied</SimulatedTag>
                    ) : (
                      words(action.status)
                    )}
                    <p className="muted">{action.detail}</p>
                  </td>
                  <td>{action.expires_at ? dateTime(action.expires_at) : "Not applied"}</td>
                  <td>
                    {can("respond") && CAN_UNDO.has(action.status) && (
                      <Button onClick={() => undo(action)}>Undo</Button>
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          );
        }}
      </Loaded>
      {dialog}
    </Panel>
  );
}

function Propose({
  status,
  onDone,
}: {
  status: ResponseState | null;
  onDone: () => void;
}) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const [type, setType] = useState("block_address");
  const devices = status?.enforcers ?? [];
  if (!can("analyze")) return null;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const element = event.currentTarget;
    const form = new FormData(element);
    const target =
      type === "block_address"
        ? { type: "address", address: String(form.get("address")).trim() }
        : { type: "host" };
    void run(() =>
      post("/response/actions", {
        asset_id: form.get("device"),
        action: type,
        target,
        duration_seconds: Number(form.get("minutes")) * 60,
        reason: form.get("reason"),
      }),
    ).then((done) => {
      if (!done) return;
      element.reset();
      setType("block_address");
      onDone();
    });
  }

  return (
    <Panel title="Propose an action">
      {devices.length === 0 ? (
        <p className="muted">A device must connect first.</p>
      ) : (
        <form className="filters" onSubmit={submit}>
          <label>
            Device
            <select name="device" required>
              {devices.map((item) => (
                <option key={item.asset_id}>{item.asset_id}</option>
              ))}
            </select>
          </label>
          <label>
            Action
            <select value={type} onChange={(event) => setType(event.target.value)}>
              <option value="block_address">Block an address</option>
              <option value="isolate_host">Isolate the device</option>
            </select>
          </label>
          {type === "block_address" && (
            <label>
              IP address
              <input name="address" required maxLength={45} />
            </label>
          )}
          <label>
            Time limit (minutes)
            <input
              name="minutes"
              type="number"
              min={1}
              max={60}
              defaultValue={15}
              required
            />
          </label>
          <label>
            Reason
            <input name="reason" required maxLength={256} />
          </label>
          <Button type="submit" primary disabled={busy}>
            Propose action
          </Button>
          {error && <Notice error>{error}</Notice>}
        </form>
      )}
      <p className="muted">
        Someone must still approve it. Pausing a process or freezing a session can only
        be suggested from an alert, because it needs an exact target.
      </p>
    </Panel>
  );
}

function Audit({ status }: { status: Polled<ResponseState> }) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const [start, setStart] = useState<number | null>(null);
  const entries = usePoll<AuditEntry[]>(
    start === null ? null : `/response/audit?after=${start}&limit=50`,
    60,
  );
  if (!can("respond")) return null;
  return (
    <Panel
      title="Audit log"
      actions={
        <Button
          disabled={busy}
          onClick={() =>
            void run(async () => {
              const result = await post<{ records_checked: number }>(
                "/response/audit/verify",
              );
              setStart(Math.max(0, result.records_checked - 50));
              status.refresh();
              entries.refresh();
            })
          }
        >
          {busy ? "Checking…" : "Check and show latest"}
        </Button>
      }
    >
      {error && <Notice error>{error}</Notice>}
      {status.data && (
        <Check ok={status.data.audit_valid}>{status.data.audit_detail}</Check>
      )}
      {start !== null && (
        <Loaded state={entries} empty="There are no records yet.">
          {(items) => (
            <Table label="Latest audit records" headings={["No.", "Time", "Event", "By"]}>
              {[...items].reverse().map((item) => (
                <tr key={item.seq}>
                  <td>{item.seq}</td>
                  <td>{dateTime(item.record.time)}</td>
                  <td>{words(item.record.event ?? "unreadable")}</td>
                  <td>{item.record.actor}</td>
                </tr>
              ))}
            </Table>
          )}
        </Loaded>
      )}
    </Panel>
  );
}

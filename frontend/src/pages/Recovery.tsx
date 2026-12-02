import { useState } from "react";
import { post } from "../api";
import { useAction, usePoll } from "../hooks";
import { useSession } from "../session";
import type { PipelineMetrics, ServiceHealth, Workflow } from "../types";
import {
  Button,
  Check,
  Facts,
  Loaded,
  Notice,
  Page,
  Panel,
  dateTime,
  useReason,
  words,
} from "../ui";

export default function Recovery() {
  return (
    <Page
      title="Recovery"
      summary="How the platform is running, and what to do when part of it stops."
    >
      <Services />
      <Pipeline />
      <Workflows />
    </Page>
  );
}

function Services() {
  const health = usePoll<ServiceHealth>("/recovery/services", 15);
  return (
    <Panel title="Services">
      <Loaded state={health}>
        {(data) =>
          data.checked_at === null ? (
            <p className="muted">Not checked yet.</p>
          ) : (
            <>
              <Facts
                items={Object.entries(data.services).map(([name, healthy]) => [
                  words(name),
                  <Check ok={healthy}>{healthy ? "Working" : "Not responding"}</Check>,
                ])}
              />
              <p className="muted">Last checked {dateTime(data.checked_at)}</p>
            </>
          )
        }
      </Loaded>
    </Panel>
  );
}

function Pipeline() {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const [requeued, setRequeued] = useState<number | null>(null);
  const metrics = usePoll<PipelineMetrics>("/pipeline/metrics", 10);

  function replay() {
    if (!window.confirm("Have you fixed the cause? Up to 100 events will be retried.")) {
      return;
    }
    void run(async () => {
      const result = await post<{ requeued: number }>(
        "/recovery/replay-dead-letters?limit=100",
      );
      setRequeued(result.requeued);
      metrics.refresh();
    });
  }

  return (
    <Panel
      title="Event pipeline"
      actions={
        can("admin") && (
          <Button disabled={busy} onClick={replay}>
            {busy ? "Retrying…" : "Retry failed events"}
          </Button>
        )
      }
    >
      {error && <Notice error>{error}</Notice>}
      {requeued !== null && <Notice>Events queued to retry: {requeued}</Notice>}
      <Loaded state={metrics}>
        {(data) => (
          <Facts
            items={[
              [
                "Status",
                <Check ok={data.status === "healthy"}>{words(data.status)}</Check>,
              ],
              ["Waiting", `${data.queue_depth} of ${data.queue_limit}`],
              ["Longest wait", `${data.oldest_event_age_seconds.toFixed(1)} seconds`],
              ...Object.entries(data.counters).map(([name, count]): [string, number] => [
                words(name),
                count,
              ]),
            ]}
          />
        )}
      </Loaded>
    </Panel>
  );
}

function Workflows() {
  const { can } = useSession();
  const workflows = usePoll<Workflow[]>("/recovery/workflows", 15);
  const [ask, dialog] = useReason();

  function acknowledge(workflow: Workflow) {
    ask({
      title: `Take on recovery: ${words(workflow.service)}`,
      details: (
        <p>
          This records that you're working on it. It closes by itself when the service
          is working again.
        </p>
      ),
      confirm: "Take on recovery",
      run: async (reason) => {
        await post(`/recovery/workflows/${workflow.id}/acknowledge`, { reason });
        workflows.refresh();
      },
    });
  }

  return (
    <Panel title="Recovery steps" wide>
      <Loaded state={workflows} empty="No service problems have been recorded.">
        {(items) => (
          <div className="cards">
            {items.map((workflow) => (
              <article key={workflow.id} className="card">
                <h3>
                  {words(workflow.service)}{" "}
                  <span className="tag">{words(workflow.status)}</span>
                </h3>
                <p>{workflow.problem}</p>
                <p className="muted">
                  <span>Found {dateTime(workflow.detected_at)}</span>
                  {workflow.resolved_at && (
                    <span>Working again {dateTime(workflow.resolved_at)}</span>
                  )}
                </p>
                {!workflow.resolved_at && (
                  <ol className="steps">
                    {workflow.steps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ol>
                )}
                {can("respond") && workflow.status === "open" && (
                  <Button onClick={() => acknowledge(workflow)}>Take on recovery</Button>
                )}
              </article>
            ))}
          </div>
        )}
      </Loaded>
      <p className="muted">
        The dashboard never runs these steps for you. Run them on the server.
      </p>
      {dialog}
    </Panel>
  );
}

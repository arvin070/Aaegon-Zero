import {
  Component,
  useCallback,
  useEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type FormEvent,
  type ReactNode,
} from "react";
import { useAction, type Loadable } from "./hooks";
import type { Mode, Range, Severity } from "./types";

export function words(value: string): string {
  if (value === "ip") return "IP address";
  const text = value.replace(/_/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function percent(value: number): string {
  return `${Math.round(value * 100)}%`;
}

export function percentRange(range: Range): string {
  return `${percent(range.value)} (${percent(range.low)} to ${percent(range.high)})`;
}

export function scoreRange(range: Range): string {
  return `${range.value.toFixed(1)} (${range.low.toFixed(1)} to ${range.high.toFixed(1)})`;
}

export function dateTime(value: string | null | undefined): string {
  if (!value) return "Never";
  return new Date(value).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Only the demo can use these prefixes. The services enforce this. */
export function isSimulated(assetId: string): boolean {
  return assetId.startsWith("demo-") || assetId.startsWith("app-demo-");
}

// Each severity has its own shape, so it never depends on colour alone.
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const SHAPES: Record<Severity, string> = {
  critical: "◆",
  high: "▲",
  medium: "■",
  low: "●",
  info: "○",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`severity severity-${severity}`}>
      <span aria-hidden="true">{SHAPES[severity]}</span> {words(severity)}
    </span>
  );
}

export function riskSeverity(risk: number): Severity {
  if (risk >= 85) return "critical";
  if (risk >= 65) return "high";
  if (risk >= 40) return "medium";
  return risk >= 20 ? "low" : "info";
}

export function SimulatedTag({ children = "Simulated" }: { children?: ReactNode }) {
  return <span className="tag simulated-tag">{children}</span>;
}

export function ModeTag({ mode }: { mode: Mode }) {
  return mode === "dry_run" ? (
    <SimulatedTag>Dry run</SimulatedTag>
  ) : (
    <span className="tag enforce-tag">Enforce</span>
  );
}

export function AssetName({ id }: { id: string }) {
  return (
    <span className="asset">
      {id} {isSimulated(id) && <SimulatedTag />}
    </span>
  );
}

export function Check({ ok, children }: { ok: boolean; children: ReactNode }) {
  return (
    <span className={ok ? "check check-ok" : "check check-bad"}>
      <span aria-hidden="true">{ok ? "✓" : "✕"}</span> {children}
    </span>
  );
}

export function Notice({
  error = false,
  simulated = false,
  children,
}: {
  error?: boolean;
  simulated?: boolean;
  children: ReactNode;
}) {
  const type = error ? " notice-error" : simulated ? " simulated" : "";
  return (
    <div className={`notice${type}`} role={error ? "alert" : undefined}>
      {children}
    </div>
  );
}

export function Warnings({ items }: { items: string[] }) {
  if (items.length === 0) return null;
  return (
    <Notice>
      <ul>
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </Notice>
  );
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  primary?: boolean;
  danger?: boolean;
}

export function Button({
  primary = false,
  danger = false,
  type = "button",
  ...props
}: ButtonProps) {
  const style = danger ? "button danger" : primary ? "button primary" : "button";
  return <button {...props} type={type} className={style} />;
}

export function Panel({
  title,
  actions,
  simulated = false,
  wide = false,
  children,
}: {
  title: string;
  actions?: ReactNode;
  simulated?: boolean;
  wide?: boolean;
  children: ReactNode;
}) {
  return (
    <section
      className={`panel${wide ? " wide" : ""}${simulated ? " simulated" : ""}`}
      aria-label={title}
    >
      <header>
        <h2>{title}</h2>
        {simulated && <SimulatedTag>Simulation</SimulatedTag>}
        {actions && <div className="actions">{actions}</div>}
      </header>
      {children}
    </section>
  );
}

export function Page({
  title,
  summary,
  children,
}: {
  title: string;
  summary: ReactNode;
  children: ReactNode;
}) {
  return (
    <>
      <div className="page-heading">
        <h1>{title}</h1>
        <p>{summary}</p>
      </div>
      <div className="grid">{children}</div>
    </>
  );
}

/** Show loading, errors and empty results the same way everywhere. */
export function Loaded<T>({
  state,
  empty,
  children,
}: {
  state: Loadable<T>;
  empty?: string;
  children: (data: T) => ReactNode;
}) {
  if (state.data === null) {
    return state.error ? (
      <Notice error>{state.error}</Notice>
    ) : (
      <p className="muted">Loading…</p>
    );
  }
  const isEmpty = Array.isArray(state.data) && state.data.length === 0;
  return (
    <>
      {state.error && <Notice error>This may be out of date. {state.error}</Notice>}
      {isEmpty && empty ? (
        <p className="muted">{empty}</p>
      ) : (
        children(state.data)
      )}
    </>
  );
}

export function Table({
  label,
  headings,
  children,
}: {
  label: string;
  headings: string[];
  children: ReactNode;
}) {
  return (
    <div className="table-scroll" tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead>
          <tr>
            {headings.map((heading) => (
              <th key={heading} scope="col">
                {heading}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="facts">
      {items.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

interface Question {
  title: string;
  details: ReactNode;
  confirm: string;
  danger?: boolean;
  run: (reason: string) => Promise<unknown>;
}

/** Ask for a reason before a change. It is saved with the change. */
export function useReason(): [(question: Question) => void, ReactNode] {
  const [question, setQuestion] = useState<Question | null>(null);
  const ask = useCallback((next: Question) => setQuestion(next), []);
  const close = useCallback(() => setQuestion(null), []);
  return [ask, question && <ReasonDialog question={question} onClose={close} />];
}

function ReasonDialog({
  question,
  onClose,
}: {
  question: Question;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const { busy, error, run } = useAction();

  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal();
  }, []);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const reason = String(new FormData(event.currentTarget).get("reason")).trim();
    if (!reason) return;
    void run(() => question.run(reason)).then((done) => {
      if (done) onClose();
    });
  }

  return (
    <dialog ref={dialog} onClose={onClose} aria-label={question.title}>
      <form onSubmit={submit}>
        <h2>{question.title}</h2>
        <div>{question.details}</div>
        <label>
          Reason
          <input name="reason" required maxLength={256} autoFocus />
        </label>
        {error && <Notice error>{error}</Notice>}
        <div className="actions">
          <Button onClick={onClose}>Cancel</Button>
          <Button
            type="submit"
            danger={question.danger}
            primary={!question.danger}
            disabled={busy}
          >
            {busy ? "Working…" : question.confirm}
          </Button>
        </div>
      </form>
    </dialog>
  );
}

/** Keeps a fault on one page from hiding the menu and emergency stop. */
export class PageBoundary extends Component<
  { children: ReactNode },
  { failed: boolean }
> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Notice error>
        This page couldn't be shown. The rest of the dashboard still works.{" "}
        <Button onClick={() => this.setState({ failed: false })}>Try again</Button>
      </Notice>
    );
  }
}

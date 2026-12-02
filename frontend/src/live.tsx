import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { get, getToken } from "./api";
import type { SecurityEvent } from "./types";

const MAX_EVENTS = 200;
const MAX_DELAY = 30_000;
// Frequent routine events would push important ones off the list.
const ROUTINE = new Set(["resource", "heartbeat"]);

interface Live {
  events: SecurityEvent[];
  status: "connecting" | "live" | "offline";
}

const LiveContext = createContext<Live>({ events: [], status: "connecting" });

export function useLive(): Live {
  return useContext(LiveContext);
}

function merge(current: SecurityEvent[], added: SecurityEvent[]): SecurityEvent[] {
  // Live events can repeat, so keep only one copy of each.
  const unique = new Map<string, SecurityEvent>();
  for (const item of [...added, ...current]) {
    if (!ROUTINE.has(item.event.payload.kind)) {
      unique.set(`${item.event.asset_id}:${item.event.event_id}`, item);
    }
  }
  return [...unique.values()]
    .sort((a, b) => Date.parse(b.received_at) - Date.parse(a.received_at))
    .slice(0, MAX_EVENTS);
}

export function LiveProvider({ children }: { children: ReactNode }) {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [status, setStatus] = useState<Live["status"]>("connecting");

  useEffect(() => {
    const controller = new AbortController();
    let socket: WebSocket | null = null;
    let timer = 0;
    let attempts = 0;
    let pending: SecurityEvent[] = [];
    let flushTimer = 0;

    // Update at most twice a second, so a burst of events cannot freeze the page.
    function queue(event: SecurityEvent) {
      pending.push(event);
      if (pending.length > MAX_EVENTS) pending = pending.slice(-MAX_EVENTS);
      if (flushTimer) return;
      flushTimer = window.setTimeout(() => {
        const batch = pending;
        pending = [];
        flushTimer = 0;
        setEvents((items) => merge(items, batch));
      }, 500);
    }

    function connect() {
      const token = getToken();
      if (!token || controller.signal.aborted) return;
      const scheme = window.location.protocol === "https:" ? "wss" : "ws";
      const current = new WebSocket(
        `${scheme}://${window.location.host}/api/v1/events/ws`,
      );
      socket = current;
      // Sent as a message, so the token never appears in a URL or access log.
      current.onopen = () => current.send(JSON.stringify({ token }));
      current.onmessage = (message: MessageEvent<string>) => {
        const body = JSON.parse(message.data) as
          | { type: "ready" }
          | { type: "event"; data: SecurityEvent };
        if (body.type === "event") {
          queue(body.data);
          return;
        }
        attempts = 0;
        setStatus("live");
        // Fill in anything missed while disconnected.
        get<SecurityEvent[]>("/events/recent", controller.signal).then(
          (recent) => setEvents((items) => merge(items, recent)),
          () => undefined,
        );
      };
      current.onclose = () => {
        if (controller.signal.aborted) return;
        setStatus("offline");
        attempts += 1;
        const delay = Math.min(MAX_DELAY, 1000 * 2 ** Math.min(attempts, 5));
        timer = window.setTimeout(connect, delay);
      };
    }

    connect();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      window.clearTimeout(flushTimer);
      socket?.close();
    };
  }, []);

  const live = useMemo(() => ({ events, status }), [events, status]);
  return <LiveContext value={live}>{children}</LiveContext>;
}

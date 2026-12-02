import { useCallback, useEffect, useRef, useState } from "react";
import { get, messageFor } from "./api";

export interface Loadable<T> {
  data: T | null;
  error: string | null;
  refresh: () => void;
}

interface Result<T> {
  path: string | null;
  data: T | null;
  error: string | null;
}

/** Load data now, then regularly while the tab is visible. A null path loads nothing. */
export function usePoll<T>(path: string | null, seconds = 30): Loadable<T> {
  const [result, setResult] = useState<Result<T>>({
    path: null,
    data: null,
    error: null,
  });
  const [version, setVersion] = useState(0);
  const refresh = useCallback(() => setVersion((value) => value + 1), []);

  useEffect(() => {
    if (path === null) return;
    const controller = new AbortController();
    let timer = 0;

    async function load(target: string) {
      if (!document.hidden) {
        try {
          const data = await get<T>(target, controller.signal);
          setResult({ path: target, data, error: null });
        } catch (error) {
          if (controller.signal.aborted) return;
          // Keep the last data for this path, and show that it may be out of date.
          setResult((previous) => ({
            path: target,
            data: previous.path === target ? previous.data : null,
            error: messageFor(error),
          }));
        }
      }
      if (!controller.signal.aborted) {
        timer = window.setTimeout(() => void load(target), seconds * 1000);
      }
    }

    void load(path);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [path, seconds, version]);

  // Never show one item's data under another item's heading.
  const current = result.path === path;
  return {
    data: current ? result.data : null,
    error: current ? result.error : null,
    refresh,
  };
}

/** Run a change, tracking its progress and any error. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const running = useRef(false);

  const run = useCallback(async (work: () => Promise<unknown>): Promise<boolean> => {
    if (running.current) return false; // Ignore double clicks.
    running.current = true;
    setBusy(true);
    setError(null);
    try {
      await work();
      return true;
    } catch (problem) {
      setError(messageFor(problem));
      return false;
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, []);

  return { busy, error, run };
}

/** The page and optional item in the address, such as #/incidents/<id>. */
export function useRoute(): [string, string | null] {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const changed = () => setHash(window.location.hash);
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  const [page = "", item] = hash.replace(/^#\/?/, "").split("/");
  try {
    return [page, item ? decodeURIComponent(item) : null];
  } catch {
    return [page, null]; // The address has invalid encoding.
  }
}

export function link(page: string, item?: string): string {
  return item ? `#/${page}/${encodeURIComponent(item)}` : `#/${page}`;
}

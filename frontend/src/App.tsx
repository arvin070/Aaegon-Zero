import {
  Suspense,
  lazy,
  useEffect,
  useState,
  type ComponentType,
  type LazyExoticComponent,
} from "react";
import { post } from "./api";
import { link, usePoll, useRoute } from "./hooks";
import { LiveProvider, useLive } from "./live";
import { SessionProvider, useSession } from "./session";
import type { ResponseState } from "./types";
import { Button, ModeTag, PageBoundary, SimulatedTag, useReason } from "./ui";

interface PageEntry {
  name: string;
  Component: LazyExoticComponent<ComponentType>;
}

// Each page loads when it is first opened, so the charts and graph don't slow sign-in.
const PAGES: Record<string, PageEntry> = {
  overview: { name: "Overview", Component: lazy(() => import("./pages/Overview")) },
  incidents: { name: "Incidents", Component: lazy(() => import("./pages/Incidents")) },
  detections: { name: "Detections", Component: lazy(() => import("./pages/Detections")) },
  graph: { name: "Threat graph", Component: lazy(() => import("./pages/ThreatGraph")) },
  paths: { name: "Attack paths", Component: lazy(() => import("./pages/Predictions")) },
  twin: { name: "Digital twin", Component: lazy(() => import("./pages/Twin")) },
  containment: {
    name: "Containment",
    Component: lazy(() => import("./pages/Containment")),
  },
  decoys: { name: "Decoys", Component: lazy(() => import("./pages/Decoys")) },
  devices: { name: "Devices", Component: lazy(() => import("./pages/Devices")) },
  models: { name: "Models", Component: lazy(() => import("./pages/Models")) },
  recovery: { name: "Recovery", Component: lazy(() => import("./pages/Recovery")) },
  account: { name: "Account", Component: lazy(() => import("./pages/Account")) },
};

const MENU: [group: string, pages: string[]][] = [
  ["Monitor", ["overview", "incidents", "detections"]],
  ["Investigate", ["graph", "paths", "twin"]],
  ["Respond", ["containment", "decoys"]],
  ["Operate", ["devices", "models", "recovery"]],
];

const LIVE_STATUS = {
  connecting: "Connecting",
  live: "Live",
  offline: "Live updates are off",
};

export function App() {
  return (
    <SessionProvider>
      <LiveProvider>
        <Shell />
      </LiveProvider>
    </SessionProvider>
  );
}

function Shell() {
  const [route] = useRoute();
  const page = Object.hasOwn(PAGES, route) ? route : "overview";
  const { name, Component } = PAGES[page]!;
  const { info } = useSession();
  const response = usePoll<ResponseState>("/response/status", 15);

  useEffect(() => {
    document.title = `${name} - AegisZero X`;
  }, [name]);

  return (
    <div className="shell">
      <Menu page={page} />
      <div className="workspace">
        <header className="topbar">
          {info?.demo_mode && <SimulatedTag>Demo: all data is made up</SimulatedTag>}
          <Connection />
          <ContainmentControl
            state={response.data}
            error={response.error}
            onChange={response.refresh}
          />
          <UserMenu />
        </header>
        {response.data?.emergency_stop && (
          <div className="stop-banner" role="alert">
            <strong>Emergency stop is on.</strong> No new containment actions can be
            applied. Reason: {response.data.stop_reason}
          </div>
        )}
        <main>
          <PageBoundary key={page}>
            <Suspense fallback={<p className="muted">Loading…</p>}>
              <Component />
            </Suspense>
          </PageBoundary>
        </main>
      </div>
    </div>
  );
}

function Menu({ page }: { page: string }) {
  const [open, setOpen] = useState(false);
  return (
    <nav className="menu" aria-label="Main" data-open={open}>
      <div className="brand">
        <span>AegisZero X</span>
        <button
          type="button"
          className="button menu-toggle"
          aria-expanded={open}
          aria-controls="menu-links"
          onClick={() => setOpen((value) => !value)}
        >
          Menu
        </button>
      </div>
      <div id="menu-links" className="menu-links">
        {MENU.map(([group, pages]) => (
          <section key={group} aria-label={group}>
            <h2>{group}</h2>
            <ul>
              {pages.map((item) => (
                <li key={item}>
                  <a
                    href={link(item)}
                    aria-current={item === page ? "page" : undefined}
                    onClick={() => setOpen(false)}
                  >
                    {PAGES[item]!.name}
                  </a>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </nav>
  );
}

function Connection() {
  const { status } = useLive();
  return (
    <span className={`connection connection-${status}`} role="status">
      {LIVE_STATUS[status]}
    </span>
  );
}

/** The containment mode and emergency stop, which are shown on every page. */
function ContainmentControl({
  state,
  error,
  onChange,
}: {
  state: ResponseState | null;
  error: string | null;
  onChange: () => void;
}) {
  const { can } = useSession();
  const [ask, dialog] = useReason();

  function stop() {
    ask({
      title: "Emergency stop",
      details: (
        <>
          <p>
            This blocks new containment actions, cancels those not yet sent and undoes
            active ones. Only an admin can clear it.
          </p>
          <p>
            A device that can't be reached undoes its own actions when it loses contact
            or their time limits end.
          </p>
        </>
      ),
      confirm: "Stop all containment",
      danger: true,
      run: async (reason) => {
        await post("/response/emergency-stop", { reason });
        onChange();
      },
    });
  }

  function clear() {
    ask({
      title: "Clear the emergency stop",
      details: (
        <p>
          New actions can be proposed and approved again. Actions that were stopped
          won't restart.
        </p>
      ),
      confirm: "Clear the stop",
      run: async (reason) => {
        await post("/response/emergency-stop/clear", { reason });
        onChange();
      },
    });
  }

  return (
    <div className="containment-control">
      {state && !error ? (
        <span>
          Containment <ModeTag mode={state.mode} />
        </span>
      ) : (
        <span className="muted">
          {error ? "Containment status unknown" : "Checking containment…"}
        </span>
      )}
      {/* The stop stays available when the status is unknown or out of date. */}
      {state?.emergency_stop && !error
        ? can("admin") && <Button onClick={clear}>Clear emergency stop</Button>
        : can("analyze") && (
            <Button danger onClick={stop}>
              Emergency stop
            </Button>
          )}
      {dialog}
    </div>
  );
}

function UserMenu() {
  const { profile, signOut } = useSession();
  return (
    <div className="user-menu">
      <a href={link("account")}>{profile.name}</a>
      <Button onClick={() => void signOut()}>Sign out</Button>
    </div>
  );
}

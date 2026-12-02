import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { SESSION_ENDED, get, getToken, post, setToken } from "./api";
import { useAction } from "./hooks";
import type { Permission, Profile, SystemInfo } from "./types";
import { Button, Notice } from "./ui";

interface Session {
  profile: Profile;
  info: SystemInfo | null;
  can: (permission: Permission) => boolean;
  signOut: () => Promise<void>;
}

const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession must be used inside SessionProvider");
  return session;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [checking, setChecking] = useState(() => getToken() !== null);

  useEffect(() => {
    const controller = new AbortController();
    get<SystemInfo>("/system/info", controller.signal).then(setInfo, () => undefined);
    if (getToken()) {
      get<Profile>("/auth/me", controller.signal)
        .then(setProfile, () => undefined)
        .finally(() => {
          if (!controller.signal.aborted) setChecking(false);
        });
    }
    const ended = () => setProfile(null);
    window.addEventListener(SESSION_ENDED, ended);
    return () => {
      controller.abort();
      window.removeEventListener(SESSION_ENDED, ended);
    };
  }, []);

  const signOut = useCallback(async () => {
    try {
      await post("/auth/logout");
    } catch {
      // Still sign out here. The session ends by itself within 8 hours.
    }
    setToken(null);
    setProfile(null);
  }, []);

  // The services check every permission too. This only hides what would be refused.
  const session = useMemo<Session | null>(
    () =>
      profile && {
        profile,
        info,
        can: (permission) => profile.permissions.includes(permission),
        signOut,
      },
    [profile, info, signOut],
  );

  if (checking) return <p className="centered">Checking your session…</p>;
  if (!session) return <SignIn info={info} onSignIn={setProfile} />;
  return <SessionContext value={session}>{children}</SessionContext>;
}

function SignIn({
  info,
  onSignIn,
}: {
  info: SystemInfo | null;
  onSignIn: (profile: Profile) => void;
}) {
  const { busy, error, run } = useAction();

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void run(async () => {
      const result = await post<{ token: string; profile: Profile }>("/auth/login", {
        username: form.get("username"),
        password: form.get("password"),
      });
      setToken(result.token);
      onSignIn(result.profile);
    });
  }

  return (
    <main className="sign-in">
      <form onSubmit={submit}>
        <h1>AegisZero X</h1>
        <p>Sign in to watch and protect your authorized systems.</p>
        {info?.demo_mode && (
          <Notice simulated>This is the demo. All of its data is made up.</Notice>
        )}
        <label>
          Username
          <input name="username" autoComplete="username" required autoFocus />
        </label>
        <label>
          Password
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </label>
        {error && <Notice error>{error}</Notice>}
        <Button primary type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </Button>
      </form>
    </main>
  );
}

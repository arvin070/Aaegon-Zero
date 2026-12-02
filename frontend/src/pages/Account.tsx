import type { FormEvent } from "react";
import { post } from "../api";
import { useAction } from "../hooks";
import { useSession } from "../session";
import { Button, Facts, Notice, Page, Panel, dateTime, words } from "../ui";

export default function Account() {
  const { profile, signOut } = useSession();
  const { busy, error, run } = useAction();

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    void run(() =>
      post("/auth/password", {
        current_password: form.get("current"),
        new_password: form.get("new"),
      }),
    ).then((done) => {
      if (done) void signOut();
    });
  }

  return (
    <Page title="Account" summary="Your access, and your password.">
      <Panel title={profile.name}>
        <Facts
          items={[
            ["Role", words(profile.role)],
            ["You can", profile.permissions.map(words).join(", ")],
            [
              "This session ends",
              profile.expires_at ? dateTime(profile.expires_at) : "When you sign out",
            ],
          ]}
        />
      </Panel>
      <Panel title="Change password">
        <form className="filters" onSubmit={submit}>
          <label>
            Current password
            <input
              name="current"
              type="password"
              autoComplete="current-password"
              required
            />
          </label>
          <label>
            New password (at least 12 characters)
            <input
              name="new"
              type="password"
              autoComplete="new-password"
              minLength={12}
              required
            />
          </label>
          <Button type="submit" primary disabled={busy}>
            Change password
          </Button>
          {error && <Notice error>{error}</Notice>}
        </form>
        <p className="muted">This signs you out everywhere.</p>
      </Panel>
    </Page>
  );
}

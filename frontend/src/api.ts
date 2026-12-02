// The session token is kept only for this browser tab. Signing out, closing the tab or
// reaching the 8-hour limit ends access from here.
const TOKEN_KEY = "aegis.session";
export const SESSION_ENDED = "aegis:session-ended";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function getToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null): void {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

async function errorMessage(response: Response): Promise<string> {
  if (response.status === 502 || response.status === 504) {
    return "This service isn't running. Check the Recovery page.";
  }
  if (response.status === 429) {
    return "Too many attempts. Wait a minute, then try again.";
  }
  if (response.headers.get("content-type")?.includes("application/json")) {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body.detail === "string") return body.detail;
  }
  return `The request failed (${response.status}).`;
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, { ...init, headers, cache: "no-store" });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, "AegisZero X can't be reached. Check that it's running.");
  }
  if (!response.ok) {
    const message = await errorMessage(response);
    // A wrong current password also returns 401, but does not end the session. Ignore
    // an old request's failure if someone has signed in again since.
    if (
      response.status === 401 &&
      token !== null &&
      token === getToken() &&
      path !== "/auth/password"
    ) {
      setToken(null);
      window.dispatchEvent(new Event(SESSION_ENDED));
    }
    throw new ApiError(response.status, message);
  }
  return response;
}

export async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  return (await (await send(path, { signal })).json()) as T;
}

export async function post<T = unknown>(path: string, body?: unknown): Promise<T> {
  const response = await send(path, {
    method: "POST",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return (response.status === 204 ? undefined : await response.json()) as T;
}

/** Download with the token in a header, so it never appears in a URL. */
export async function download(path: string, fallbackName: string): Promise<void> {
  const response = await send(path);
  const disposition = response.headers.get("content-disposition") ?? "";
  const name = /filename="([A-Za-z0-9._-]+)"/.exec(disposition)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  // Give the browser time to start the download before removing the data.
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function messageFor(error: unknown): string {
  return error instanceof Error ? error.message : "Something went wrong.";
}

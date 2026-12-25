import { useCallback, useEffect, useState } from "react";

export type Organization = {
  id: string; name: string; slug: string; role: string;
  expires_at: string | null; permissions: string[];
};
export type Me = {
  user_id: string | null; name: string; email: string; csrf: string;
  mfa_at: number; step_up_age: number; super_admin: boolean; organizations: Organization[];
};

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

let csrf = "";
export const setCsrf = (value: string) => { csrf = value; };

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: {
        ...(method === "GET" ? {} : { "X-UCD-CSRF": csrf }),
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "offline", "The platform cannot be reached. Check your connection.");
  }
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.detail;
    if (response.status === 401 && path !== "/me") window.dispatchEvent(new Event("signed-out"));
    throw new ApiError(response.status, detail?.code ?? "unknown", detail?.message ?? "Something went wrong.");
  }
  return data as T;
}

/** Loads a resource, optionally again every `everyMs`. Old data stays visible if a reload fails. */
export function useResource<T>(path: string, everyMs = 0) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const load = useCallback(async () => {
    try {
      setData(await api<T>(path));
      setError(undefined);
    } catch (e) {
      setError(e as ApiError);
    }
  }, [path]);
  useEffect(() => {
    void load();
    if (!everyMs) return;
    const timer = setInterval(() => { if (!document.hidden) void load(); }, everyMs);
    return () => clearInterval(timer);
  }, [load, everyMs]);
  return { data, error, reload: load };
}

export const signIn = (next: string, stepUp = false) =>
  window.location.assign(`/api/auth/login?next=${encodeURIComponent(next)}${stepUp ? "&step_up=true" : ""}`);

export const when = (value: string) =>
  new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

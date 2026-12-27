// The typed API client, generated from crates/netronym-api/openapi.json (`scripts/web.sh api`).
import createClient, { type Middleware } from "openapi-fetch";
import type { components, paths } from "./schema";

export type Schemas = components["schemas"];

/** The path the UI is served under (`[http] base_path`, from the page's `<base href>`), without
 * a trailing slash: "" at the root, "/netronym" under a reverse proxy. */
export const BASE_PATH = new URL(document.baseURI).pathname.replace(/\/$/, "");

export const API_BASE = `${BASE_PATH}/api/v1`;

export const api = createClient<paths>({ baseUrl: API_BASE, credentials: "same-origin" });

/** An error answer from the API (`{"error": {"code", "message"}}`). */
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

let onUnauthorized: () => void = () => {};

/** Called when a request answers 401 (the session ended). */
export function setUnauthorizedHandler(f: () => void) {
  onUnauthorized = f;
}

const unauthorized: Middleware = {
  onResponse({ request, response }) {
    // The login and status calls handle 401 themselves.
    if (response.status === 401 && !new URL(request.url).pathname.endsWith("/session")) {
      onUnauthorized();
    }
    return response;
  },
};
api.use(unauthorized);

/** The data of an openapi-fetch result, or throws its error as an ApiError. */
export async function unwrap<T>(
  p: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await p;
  if (error !== undefined || !response.ok) {
    const e = (error as { error?: { code?: string; message?: string } } | undefined)?.error;
    throw new ApiError(response.status, e?.code ?? "error", e?.message ?? response.statusText);
  }
  return data as T;
}

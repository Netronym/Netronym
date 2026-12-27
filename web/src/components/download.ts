// Downloads and raw API requests.
import { API_BASE } from "../api/client";
/** Saves `blob` as a file named `name`. */
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Fetches an API path (cookie session) and returns the response, throwing the API's message. */
export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const r = await fetch(`${API_BASE}${path}`, { credentials: "same-origin", ...init });
  if (!r.ok) {
    let message = r.statusText;
    try {
      message = (await r.json()).error?.message ?? message;
    } catch {
      /* not JSON */
    }
    throw new Error(message);
  }
  return r;
}

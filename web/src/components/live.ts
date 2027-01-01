// Server-sent event streams: the query log as it is written, and what happens on the server.
// The cookie session authenticates an `EventSource`; it is same-origin, so it works under a base
// path too.
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { API_BASE, type Schemas } from "../api/client";

type Row = Schemas["LogRow"];

/** The URL of a stream, with the parameters that have a value. */
export function streamUrl(path: "/querylog/stream" | "/events", params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return `${API_BASE}${path}${s ? `?${s}` : ""}`;
}

/** `rows` without the later repeats of an id. */
export function dedupeById<T extends { id: number }>(rows: T[]): T[] {
  const seen = new Set<number>();
  return rows.filter((r) => !seen.has(r.id) && !!seen.add(r.id));
}

/** `prev` (newest first) with `incoming` (oldest first) on top: newest first, no repeats, at most `cap`. */
export function mergeLive(prev: Row[], incoming: Row[], cap = 1000): Row[] {
  return dedupeById([...incoming.slice().reverse(), ...prev]).slice(0, cap);
}

/** How often rows that arrived are handed to React. */
const FLUSH_MS = 500;
/** Rows per second the server may send. */
const LIVE_RATE = 50;

export interface LiveQueryLog {
  rows: Row[];
  /** Rows the server left out to keep up, since the view was opened. */
  skipped: number;
  /** Older matching rows were not sent: over the rate cap, or cut when resuming. */
  gap: boolean;
  /** `[query_log] enabled`, once the stream says. */
  enabledOnServer: boolean | undefined;
  /** Why the stream ended. */
  error: string | null;
}

const EMPTY: LiveQueryLog = { rows: [], skipped: 0, gap: false, enabledOnServer: undefined, error: null };

interface QueriesFrame {
  entries: Row[];
  skipped: number;
  gap: boolean;
}

/**
 * The rows of the local query log as they are stored. `after` is the newest row the page already
 * shows; while paused the stream is closed and resumed from the last row it delivered.
 */
export function useLiveQueryLog(opts: { enabled: boolean; paused: boolean; filters: Record<string, string | undefined>; after: number | null }): LiveQueryLog & { reset: () => void } {
  const { enabled, paused } = opts;
  const key = JSON.stringify(opts.filters);
  const [state, setState] = useState<LiveQueryLog>(EMPTY);
  const buffer = useRef<{ rows: Row[]; skipped: number; gap: boolean }>({ rows: [], skipped: 0, gap: false });
  const lastId = useRef<number | null>(null);
  const seed = useRef(opts.after);
  seed.current = opts.after;
  const filters = useRef(opts.filters);
  filters.current = opts.filters;

  useEffect(() => {
    buffer.current = { rows: [], skipped: 0, gap: false };
    lastId.current = null;
    setState(EMPTY);
  }, [key, enabled]);

  // The query log was cleared: what was shown is gone, and the ids start over from the new rows.
  const reset = useCallback(() => {
    buffer.current = { rows: [], skipped: 0, gap: false };
    lastId.current = 0;
    setState((s) => ({ ...EMPTY, enabledOnServer: s.enabledOnServer }));
  }, []);

  useEffect(() => {
    if (!enabled || paused) return;
    const flush = () => {
      const b = buffer.current;
      if (b.rows.length === 0 && b.skipped === 0 && !b.gap) return;
      buffer.current = { rows: [], skipped: 0, gap: false };
      setState((s) => ({ ...s, rows: mergeLive(s.rows, b.rows), skipped: s.skipped + b.skipped, gap: s.gap || b.gap }));
    };
    const es = new EventSource(streamUrl("/querylog/stream", { ...filters.current, after: lastId.current ?? seed.current ?? undefined, rate: LIVE_RATE }));
    es.addEventListener("ready", (ev) => {
      const d = JSON.parse((ev as MessageEvent<string>).data) as { enabled: boolean };
      setState((s) => ({ ...s, enabledOnServer: d.enabled, error: null }));
    });
    es.addEventListener("queries", (ev) => {
      const m = ev as MessageEvent<string>;
      const d = JSON.parse(m.data) as QueriesFrame;
      buffer.current.rows.push(...d.entries);
      buffer.current.skipped += d.skipped;
      buffer.current.gap ||= d.gap;
      const id = Number(m.lastEventId);
      if (Number.isFinite(id) && m.lastEventId !== "") lastId.current = Math.max(lastId.current ?? 0, id);
    });
    es.addEventListener("cleared", reset);
    es.addEventListener("end", (ev) => {
      const d = JSON.parse((ev as MessageEvent<string>).data) as { reason: string };
      flush();
      es.close();
      setState((s) => ({ ...s, error: d.reason }));
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) setState((s) => ({ ...s, error: "closed" }));
    };
    const timer = setInterval(flush, FLUSH_MS);
    return () => {
      clearInterval(timer);
      es.close();
      flush();
    };
  }, [key, enabled, paused, reset]);

  return { ...state, reset };
}

/** How long to wait before reopening `/events` after the server shut down: doubling, up to 30 seconds. */
export function reconnectDelay(attempt: number): number {
  return Math.min(30_000, 1000 * 2 ** attempt);
}

/** `EventSource.CLOSED`, which a test double may not have. */
const CLOSED = 2;

/**
 * Follows `/events` for `types` (and `resync`). When the server ends the stream with `shutdown`
 * the stream is opened again after a delay (backing off while it is unreachable), and `onReopened`
 * is called at its first `ready`: what was cached may have changed meanwhile. Other reasons
 * (`unauthorized`, `forbidden`) close it for good. Returns the function that stops it.
 */
export function connectServerEvents(o: {
  types: string[];
  onEvent: (type: string, data: unknown) => void;
  onReopened: () => void;
  open?: (url: string) => EventSource;
}): () => void {
  const url = streamUrl("/events", { types: o.types.join(",") });
  const create = o.open ?? ((u: string) => new EventSource(u));
  let es: EventSource | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  let reopening = false;
  let attempt = 0;
  const retry = () => {
    if (stopped) return;
    reopening = true;
    clearTimeout(timer);
    timer = setTimeout(connect, reconnectDelay(attempt++));
  };
  const connect = () => {
    const s = create(url);
    es = s;
    s.addEventListener("ready", () => {
      attempt = 0;
      if (reopening) {
        reopening = false;
        o.onReopened();
      }
    });
    for (const type of [...o.types, "resync"]) {
      s.addEventListener(type, (ev) => {
        let data: unknown = null;
        try {
          data = JSON.parse((ev as MessageEvent<string>).data);
        } catch {
          /* not JSON */
        }
        o.onEvent(type, data);
      });
    }
    s.addEventListener("end", (ev) => {
      s.close();
      let reason: unknown;
      try {
        reason = (JSON.parse((ev as MessageEvent<string>).data) as { reason?: string }).reason;
      } catch {
        /* no reason */
      }
      if (reason === "shutdown") retry();
    });
    s.onerror = () => {
      if (s.readyState === CLOSED && reopening) retry();
    };
  };
  connect();
  return () => {
    stopped = true;
    clearTimeout(timer);
    es?.close();
  };
}

/** Calls `onEvent` for each of the server's events of `types` (and `resync`, when the client should refetch everything). */
export function useServerEvents(types: string[], onEvent: (type: string, data: unknown) => void) {
  const qc = useQueryClient();
  const handler = useRef(onEvent);
  useEffect(() => {
    handler.current = onEvent;
  });
  const key = types.join(",");
  useEffect(() => {
    if (!key) return;
    return connectServerEvents({
      types: key.split(","),
      onEvent: (type, data) => handler.current(type, data),
      onReopened: () => {
        void qc.invalidateQueries();
        handler.current("resync", null);
      },
    });
  }, [key, qc]);
}

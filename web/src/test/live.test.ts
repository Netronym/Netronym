import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";
import { connectServerEvents, dedupeById, mergeLive, reconnectDelay, streamUrl, useLiveQueryLog } from "../components/live";
import type { Schemas } from "../api/client";

/** An `EventSource` that the test drives. */
class FakeSource {
  static all: FakeSource[] = [];
  readyState = 0;
  onerror: (() => void) | null = null;
  private handlers = new Map<string, ((ev: unknown) => void)[]>();
  closed = false;
  constructor(public url: string) {
    FakeSource.all.push(this);
  }
  addEventListener(type: string, h: (ev: unknown) => void) {
    this.handlers.set(type, [...(this.handlers.get(type) ?? []), h]);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  emit(type: string, data: unknown = {}, lastEventId = "") {
    for (const h of this.handlers.get(type) ?? []) h({ data: JSON.stringify(data), lastEventId });
  }
}

beforeEach(() => {
  FakeSource.all = [];
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const row = (id: number) => ({ id, qname: `n${id}.test` }) as unknown as Schemas["LogRow"];

describe("mergeLive", () => {
  it("puts the newest first, whatever the order it arrived in", () => {
    const out = mergeLive([row(3), row(2)], [row(4), row(5)]);
    expect(out.map((r) => r.id)).toEqual([5, 4, 3, 2]);
  });
  it("drops rows it already has", () => {
    const out = mergeLive([row(3), row(2)], [row(3), row(4)]);
    expect(out.map((r) => r.id)).toEqual([4, 3, 2]);
  });
  it("keeps at most the cap, the newest", () => {
    const out = mergeLive([row(2), row(1)], [row(3), row(4), row(5)], 3);
    expect(out.map((r) => r.id)).toEqual([5, 4, 3]);
    expect(mergeLive([], Array.from({ length: 1200 }, (_, i) => row(i)))).toHaveLength(1000);
  });
});

describe("dedupeById", () => {
  it("keeps the first occurrence", () => {
    expect(dedupeById([{ id: 1, v: "a" }, { id: 2, v: "b" }, { id: 1, v: "c" }])).toEqual([
      { id: 1, v: "a" },
      { id: 2, v: "b" },
    ]);
  });
});

describe("streamUrl", () => {
  it("names the stream under the API base", () => {
    expect(streamUrl("/events", {})).toMatch(/\/api\/v1\/events$/);
  });
  it("leaves out empty filters and keeps after and rate", () => {
    const u = streamUrl("/querylog/stream", { name: "*.test", client: "", group: undefined, after: 0, rate: 50 });
    expect(u).toMatch(/\/api\/v1\/querylog\/stream\?/);
    const q = new URLSearchParams(u.split("?")[1]);
    expect(Object.fromEntries(q)).toEqual({ name: "*.test", after: "0", rate: "50" });
  });
});

describe("connectServerEvents", () => {
  const open = (u: string) => new FakeSource(u) as unknown as EventSource;

  it("opens the stream again after a shutdown and says so at the next ready", () => {
    const onReopened = vi.fn();
    const onEvent = vi.fn();
    const stop = connectServerEvents({ types: ["protection"], onEvent, onReopened, open });
    const first = FakeSource.all[0];
    first.emit("ready");
    expect(onReopened).not.toHaveBeenCalled();
    first.emit("end", { reason: "shutdown" });
    expect(first.closed).toBe(true);
    expect(FakeSource.all).toHaveLength(1);
    vi.advanceTimersByTime(reconnectDelay(0));
    expect(FakeSource.all).toHaveLength(2);
    const second = FakeSource.all[1];
    expect(onReopened).not.toHaveBeenCalled();
    second.emit("ready");
    expect(onReopened).toHaveBeenCalledTimes(1);
    second.emit("protection", { active: false });
    expect(onEvent).toHaveBeenCalledWith("protection", { active: false });
    second.emit("ready");
    expect(onReopened).toHaveBeenCalledTimes(1);
    stop();
    expect(second.closed).toBe(true);
  });

  it("backs off while the server is down, and starts over once it answers", () => {
    const onReopened = vi.fn();
    connectServerEvents({ types: ["message"], onEvent: vi.fn(), onReopened, open });
    FakeSource.all[0].emit("end", { reason: "shutdown" });
    vi.advanceTimersByTime(1000);
    expect(FakeSource.all).toHaveLength(2);
    FakeSource.all[1].readyState = 2;
    FakeSource.all[1].onerror?.();
    vi.advanceTimersByTime(1999);
    expect(FakeSource.all).toHaveLength(2);
    vi.advanceTimersByTime(1);
    expect(FakeSource.all).toHaveLength(3);
    FakeSource.all[2].emit("ready");
    expect(onReopened).toHaveBeenCalledTimes(1);
    FakeSource.all[2].emit("end", { reason: "shutdown" });
    vi.advanceTimersByTime(1000);
    expect(FakeSource.all).toHaveLength(4);
  });

  it("stays closed for unauthorized and forbidden, and when stopped", () => {
    for (const reason of ["unauthorized", "forbidden"]) {
      FakeSource.all = [];
      connectServerEvents({ types: ["message"], onEvent: vi.fn(), onReopened: vi.fn(), open });
      FakeSource.all[0].emit("end", { reason });
      vi.advanceTimersByTime(60_000);
      expect(FakeSource.all).toHaveLength(1);
    }
    FakeSource.all = [];
    const stop = connectServerEvents({ types: ["message"], onEvent: vi.fn(), onReopened: vi.fn(), open });
    FakeSource.all[0].emit("end", { reason: "shutdown" });
    stop();
    vi.advanceTimersByTime(60_000);
    expect(FakeSource.all).toHaveLength(1);
  });
});

describe("useLiveQueryLog", () => {
  const queries = (ids: number[], extra: object = {}) => ({ entries: ids.map(row), skipped: 0, gap: false, ...extra });

  it("drops what it showed when the query log is cleared, and takes the rows that start over", () => {
    vi.stubGlobal("EventSource", FakeSource);
    const { result } = renderHook(() => useLiveQueryLog({ enabled: true, paused: false, filters: {}, after: 40 }));
    const es = FakeSource.all[0];
    expect(es.url).toContain("after=40");
    act(() => {
      es.emit("ready", { enabled: true });
      es.emit("queries", queries([41, 42], { skipped: 3, gap: true }), "42");
      vi.advanceTimersByTime(600);
    });
    expect(result.current.rows.map((r) => r.id)).toEqual([42, 41]);
    expect([result.current.skipped, result.current.gap]).toEqual([3, true]);

    act(() => {
      es.emit("queries", queries([43]), "43");
      es.emit("cleared", {}, "0");
      es.emit("queries", queries([1, 2]), "2");
      vi.advanceTimersByTime(600);
    });
    expect(result.current.rows.map((r) => r.id)).toEqual([2, 1]);
    expect([result.current.skipped, result.current.gap]).toEqual([0, false]);
    expect(result.current.enabledOnServer).toBe(true);
  });

  it("resumes after a clear from the start, and reset clears the view by hand", () => {
    vi.stubGlobal("EventSource", FakeSource);
    const { result, rerender } = renderHook((p: { paused: boolean }) => useLiveQueryLog({ enabled: true, paused: p.paused, filters: {}, after: 40 }), {
      initialProps: { paused: false },
    });
    act(() => {
      FakeSource.all[0].emit("queries", queries([41]), "41");
      vi.advanceTimersByTime(600);
    });
    act(() => result.current.reset());
    expect(result.current.rows).toEqual([]);
    rerender({ paused: true });
    rerender({ paused: false });
    expect(FakeSource.all[FakeSource.all.length - 1].url).toContain("after=0");
  });
});

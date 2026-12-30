import i18n from "../i18n";
import { EditConflict, applyPatch, changedKeys, deepEqual, mergePatch, patchWithRetry, prune } from "../components/patch";
import { timeLeft } from "../components/pause";

const answer = (status: number, data?: unknown) => ({ data, response: new Response(null, { status }) });

describe("merge patches", () => {
  it("prune and deepEqual ignore nulls and key order", () => {
    expect(prune({ a: null, b: { c: undefined, d: 1 }, e: [1, null] })).toEqual({ b: { d: 1 }, e: [1, null] });
    expect(deepEqual({ a: 1, b: [1, { c: 2 }] }, { b: [1, { c: 2 }], a: 1 })).toBe(true);
    expect(deepEqual({ a: 1 }, { a: 1, b: 2 })).toBe(false);
    expect(deepEqual([1, 2], [2, 1])).toBe(false);
  });

  it("builds a diff: nulls remove, objects merge, arrays are replaced whole", () => {
    const from = { a: 1, b: { c: 1, d: 2 }, e: [1] };
    const to = { b: { c: 1, d: 3 }, e: [2], f: true };
    expect(mergePatch(from, to)).toEqual({ a: null, b: { d: 3 }, e: [2], f: true });
    expect(mergePatch(from, from)).toEqual({});
    expect(mergePatch({ a: 1, b: null }, { a: 1 })).toEqual({});
    expect(mergePatch({ a: 1 }, { a: 1, b: undefined })).toEqual({});
  });

  it("applyPatch(from, mergePatch(from, to)) gives to", () => {
    const from = { a: 1, b: { c: 1, d: 2 }, e: [1], g: { h: 1 } };
    const to = { b: { c: 1, d: 3 }, e: [2], f: true, g: { i: { j: 1 } } };
    expect(applyPatch(from, mergePatch(from, to))).toEqual(prune(to));
    expect(from.a).toBe(1);
  });

  it("names the top-level keys that differ", () => {
    expect(changedKeys({ a: 1, b: { c: 1 }, d: null }, { a: 1, b: { c: 2 }, e: 1 }).sort()).toEqual(["b", "e"]);
  });
});

describe("patchWithRetry", () => {
  const base = { name: "x", comment: "old" };
  const reread = (value: Record<string, unknown>, etag = "2") => async () => ({ raw: value, value, etag });

  it("returns the answer", async () => {
    const send = vi.fn(async () => answer(200, { name: "x" }));
    expect(await patchWithRetry({ base, next: { ...base, comment: "new" }, etag: "1", send, reread: reread(base) })).toEqual({ name: "x" });
    expect(send).toHaveBeenCalledWith({ comment: "new" }, "1");
  });

  it("sends nothing when nothing changed", async () => {
    const send = vi.fn();
    expect(await patchWithRetry({ base, next: { ...base }, etag: "1", send, reread: reread(base) })).toBeNull();
    expect(send).not.toHaveBeenCalled();
  });

  it("resends with the fresh tag when other fields changed meanwhile", async () => {
    const send = vi.fn().mockResolvedValueOnce(answer(412)).mockResolvedValueOnce(answer(200, { ok: true }));
    const fresh = { name: "x", comment: "old", safe_search: { enabled: true } };
    const got = await patchWithRetry({ base, next: { name: "x", comment: "mine" }, etag: "1", send, reread: reread(fresh) });
    expect(got).toEqual({ ok: true });
    expect(send).toHaveBeenNthCalledWith(2, { comment: "mine" }, "2");
  });

  it("reports a conflict when the same fields changed", async () => {
    const send = vi.fn().mockResolvedValue(answer(412));
    const fresh = { name: "x", comment: "theirs" };
    const e = (await patchWithRetry({ base, next: { name: "x", comment: "mine" }, etag: "1", send, reread: reread(fresh) }).catch((x: unknown) => x)) as EditConflict;
    expect(e).toBeInstanceOf(EditConflict);
    expect(e.fields).toEqual(["comment"]);
    expect(e.base).toEqual(fresh);
    expect(e.etag).toBe("2");
    expect(e.patch).toEqual({ comment: "mine" });
    expect(send).toHaveBeenCalledTimes(1);
  });
});

describe("timeLeft", () => {
  const t = i18n.t.bind(i18n);
  const left = (ms: number) => timeLeft(new Date(1_000_000 + ms).toISOString(), 1_000_000, t);
  it("scales with the time left", () => {
    expect(left(59_000)).toBe("< 1 min");
    expect(left(25 * 60_000)).toBe("25 min");
    expect(left((3 * 60 + 5) * 60_000)).toBe("3 h 5 min");
    expect(left(50 * 3_600_000)).toBe("2 d 2 h");
  });
});

import { addUrl, addedLists, filterCatalog, languageName, urlKey, type CatalogEntry } from "../components/ListCatalogPicker";

const entry = (key: string, extra: Partial<CatalogEntry> = {}): CatalogEntry => ({
  key,
  source: "adguard",
  name: key.toUpperCase(),
  description: "",
  group: "General",
  tags: [],
  languages: [],
  url: `https://example.test/${key}.txt`,
  deprecated: false,
  ...extra,
});

describe("filterCatalog", () => {
  const all = [
    entry("ads", { description: "Blocks Advertising", tags: ["purpose:general"] }),
    entry("german", { group: "Regional", languages: ["de"], tags: ["problematic"] }),
    entry("old", { deprecated: true }),
  ];
  const any = { query: "", group: "", tag: "", language: "", showDeprecated: false };
  const keys = (f: Partial<typeof any>) => filterCatalog(all, { ...any, ...f }).map((l) => l.key);
  it("hides deprecated lists unless asked", () => {
    expect(keys({})).toEqual(["ads", "german"]);
    expect(keys({ showDeprecated: true })).toEqual(["ads", "german", "old"]);
  });
  it("searches name, description, key and tags, ignoring case", () => {
    expect(keys({ query: "ADVERTISING" })).toEqual(["ads"]);
    expect(keys({ query: "german" })).toEqual(["german"]);
    expect(keys({ query: "problem" })).toEqual(["german"]);
    expect(keys({ query: "nothing" })).toEqual([]);
  });
  it("filters by group, tag and language", () => {
    expect(keys({ group: "Regional" })).toEqual(["german"]);
    expect(keys({ tag: "purpose:general" })).toEqual(["ads"]);
    expect(keys({ language: "de" })).toEqual(["german"]);
    expect(keys({ language: "fr" })).toEqual([]);
  });
});

describe("addedLists", () => {
  it("matches the download URL or the list's own URL, with the scheme and host in any case", () => {
    const l = entry("a", { url: "https://Mirror.Example/a.txt", source_url: "https://origin.example/a.txt" });
    expect(addedLists(l, [{ url: " https://mirror.example/a.txt" }])).toBe(true);
    expect(addedLists(l, [{ url: "HTTPS://ORIGIN.example/a.txt" }])).toBe(true);
    expect(addedLists(l, [{ url: "https://mirror.example/A.txt" }])).toBe(false);
    expect(addedLists(entry("b"), [])).toBe(false);
  });
  it("keeps paths as they are", () => {
    expect(urlKey(" /etc/lists/a.txt ")).toBe("/etc/lists/a.txt");
  });
});

describe("addUrl", () => {
  const mirror = { url: "https://mirror.example/a.txt", source_url: "https://origin.example/a.txt" };
  it("prefers the list's own location for a deprecated entry", () => {
    expect(addUrl(entry("a", { ...mirror, deprecated: true }))).toBe("https://origin.example/a.txt");
  });
  it("uses the download URL otherwise", () => {
    expect(addUrl(entry("a", mirror))).toBe("https://mirror.example/a.txt");
    expect(addUrl(entry("b", { deprecated: true }))).toBe("https://example.test/b.txt");
  });
});

describe("languageName", () => {
  it("names the language, or gives the code back", () => {
    expect(languageName("de")).toBe("German");
    expect(languageName("not a code!")).toBe("not a code!");
  });
});

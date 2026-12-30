import { Alert, Badge, Button, Checkbox, Group, ScrollArea, SegmentedControl, Stack, Text, Textarea, TextInput } from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../api/client";
import { ListLabel, useListMode } from "./ListInput";
import { showError } from "./util";

type List = Schemas["ListInfo"];

/** A short name from a list's URL: the host and the last path parts (`raw.githubusercontent.com
 * › StevenBlack/hosts/…/hosts`), or a local path's file name. */
export function nameFromUrl(url: string): string {
  try {
    const u = new URL(url.trim());
    const parts = u.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    if (parts.length === 0) return u.host;
    const path = parts.length > 3 ? [parts[0], parts[1], "…", parts[parts.length - 1]] : parts;
    return `${u.host.replace(/^www\./, "")} › ${path.join("/")}`;
  } catch {
    return url.trim().split("/").pop() || url;
  }
}

export function listLabel(l: List): string {
  return l.name ?? l.title ?? nameFromUrl(l.url);
}

/** The lists sorted A-Z by name, then URL. */
export function sortLists(lists: List[]): List[] {
  return [...lists].sort((a, b) => listLabel(a).localeCompare(listLabel(b), undefined, { sensitivity: "base", numeric: true }) || a.url.localeCompare(b.url));
}

/** Splits pasted text into the known lists' ids and the URLs no list has. */
export function matchUrls(text: string, lists: List[]): { ids: number[]; unknown: string[] } {
  const byUrl = new Map(lists.map((l) => [l.url.trim(), l.id]));
  const ids = new Set<number>();
  const unknown: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const url = line.trim();
    if (!url || url.startsWith("#")) continue;
    const id = byUrl.get(url);
    if (id != null) ids.add(id);
    else if (!unknown.includes(url)) unknown.push(url);
  }
  return { ids: [...ids].sort((a, b) => a - b), unknown };
}

/**
 * Chooses filter lists: checkboxes with search and select-all, or (in text mode) the URLs one
 * per line, A-Z, for pasting or deleting many at once. URLs that are not filter lists yet can be
 * added in one go.
 */
export function FilterListPicker({ value, onChange, disabled }: { value: number[]; onChange: (ids: number[]) => void; disabled?: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const lists = useQuery({ queryKey: ["lists"], queryFn: () => unwrap(api.GET("/filtering/lists")) });
  const [mode, setMode] = useListMode();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState("all");
  const [unknown, setUnknown] = useState<string[]>([]);
  const [adding, setAdding] = useState(false);
  const all = useMemo(() => sortLists(lists.data ?? []), [lists.data]);
  const selected = new Set(value);
  const urlsText = all
    .filter((l) => selected.has(l.id))
    .map((l) => l.url)
    .sort((a, b) => a.localeCompare(b))
    .join("\n");
  const [text, setText] = useState(urlsText);
  const [editing, setEditing] = useState(false);
  useEffect(() => {
    if (!editing) setText(urlsText);
  }, [urlsText, editing]);
  const q = query.trim().toLowerCase();
  const shown = all.filter((l) => (kind === "all" || (l.kind ?? "block") === kind) && (!q || listLabel(l).toLowerCase().includes(q) || l.url.toLowerCase().includes(q)));
  const setMany = (ids: number[], on: boolean) => {
    const next = new Set(value);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    onChange([...next].sort((a, b) => a - b));
  };
  const addUnknown = async () => {
    setAdding(true);
    const added: number[] = [];
    try {
      for (const url of unknown) {
        const l = await unwrap(api.POST("/filtering/lists", { body: { url, name: null, kind: "block", enabled: true, comment: null } }));
        added.push(l.id);
      }
      setUnknown([]);
    } catch (e) {
      showError(e);
      setUnknown((u) => u.slice(added.length));
    } finally {
      setAdding(false);
      if (added.length) onChange([...new Set([...value, ...added])].sort((a, b) => a - b));
      void qc.invalidateQueries({ queryKey: ["lists"] });
    }
  };
  const header = <ListLabel label={t("Filter lists")} mode={mode} setMode={setMode} />;
  if (mode === "lines") {
    return (
      <Stack gap="xs">
        <Textarea
          label={header}
          description={t("{{n}} of {{total}} lists chosen. One URL per line, kept A-Z; paste or delete as many as you like.", { n: value.length, total: all.length })}
          autosize
          minRows={3}
          maxRows={18}
          disabled={disabled}
          styles={{ input: { fontFamily: "monospace", fontSize: 12 } }}
          value={text}
          onFocus={() => setEditing(true)}
          onChange={(e) => setText(e.currentTarget.value)}
          onBlur={() => {
            setEditing(false);
            const m = matchUrls(text, all);
            setUnknown(m.unknown);
            onChange(m.ids);
          }}
        />
        {unknown.length > 0 && (
          <Alert color="yellow" title={t("{{n}} URLs are not filter lists yet", { n: unknown.length })}>
            <Text size="xs" ff="monospace" style={{ whiteSpace: "pre-wrap" }} mb="xs">
              {unknown.slice(0, 10).join("\n")}
              {unknown.length > 10 && `\n${t("and {{n}} more", { n: unknown.length - 10 })}`}
            </Text>
            <Group gap="xs">
              <Button size="xs" loading={adding} onClick={addUnknown} disabled={disabled}>
                {t("Add them as block lists and choose them")}
              </Button>
              <Button size="xs" variant="subtle" onClick={() => setUnknown([])}>
                {t("Ignore")}
              </Button>
            </Group>
          </Alert>
        )}
      </Stack>
    );
  }
  return (
    <Stack gap="xs">
      <Text size="sm" fw={500} component="div">
        {header}
      </Text>
      <Group gap="xs" wrap="wrap">
        <TextInput size="xs" leftSection={<IconSearch size={14} />} placeholder={t("Search lists")} value={query} onChange={(e) => setQuery(e.currentTarget.value)} w={240} />
        <SegmentedControl
          size="xs"
          value={kind}
          onChange={setKind}
          data={[
            { value: "all", label: t("All") },
            { value: "block", label: t("Block") },
            { value: "allow", label: t("Allow") },
          ]}
        />
        <Text size="xs" c="dimmed">
          {t("{{n}} of {{total}} chosen", { n: value.length, total: all.length })}
        </Text>
        <Button size="compact-xs" variant="light" disabled={disabled || shown.length === 0} onClick={() => setMany(shown.map((l) => l.id), true)}>
          {q || kind !== "all" ? t("Choose shown") : t("Choose all")}
        </Button>
        <Button size="compact-xs" variant="default" disabled={disabled || shown.length === 0} onClick={() => setMany(shown.map((l) => l.id), false)}>
          {q || kind !== "all" ? t("Clear shown") : t("Clear all")}
        </Button>
      </Group>
      <ScrollArea.Autosize mah={320} type="auto" offsetScrollbars>
        <Stack gap={4}>
          {shown.map((l) => (
            <Checkbox
              key={l.id}
              size="xs"
              disabled={disabled}
              checked={selected.has(l.id)}
              onChange={(e) => setMany([l.id], e.currentTarget.checked)}
              label={
                <Group gap={6} wrap="nowrap">
                  <Badge size="xs" variant="light" color={l.kind === "allow" ? "green" : "red"}>
                    {l.kind === "allow" ? t("allow") : t("block")}
                  </Badge>
                  <Text size="xs" lineClamp={1}>
                    {listLabel(l)}
                    {l.mode === "trial" && ` (${t("trial")})`}
                  </Text>
                  {listLabel(l) !== l.url && (
                    <Text size="xs" c="dimmed" lineClamp={1}>
                      {l.url}
                    </Text>
                  )}
                  {l.enabled === false && (
                    <Badge size="xs" variant="outline" color="gray">
                      {t("off")}
                    </Badge>
                  )}
                </Group>
              }
            />
          ))}
        </Stack>
      </ScrollArea.Autosize>
    </Stack>
  );
}

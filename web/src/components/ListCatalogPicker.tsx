import { Anchor, Badge, Button, Card, Group, Modal, NativeSelect, ScrollArea, Stack, Switch, Text, TextInput, Tooltip } from "@mantine/core";
import { IconRefresh, IconSearch } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../api/client";
import { useAuth } from "../auth";
import { showError, showSaved } from "./util";

export type CatalogEntry = Schemas["CatalogList"];

/** A URL as a key: the scheme and host in any case are the same, spaces around it don't count. */
export function urlKey(u: string): string {
  const t = u.trim();
  try {
    const p = new URL(t);
    return /^https?:$/.test(p.protocol) ? p.toString() : t;
  } catch {
    return t;
  }
}

/** Whether a configured list already uses the catalog entry's download URL (or its own URL). */
export function addedLists(entry: Pick<CatalogEntry, "url" | "source_url">, lists: { url: string }[]): boolean {
  const keys = new Set(lists.map((l) => urlKey(l.url)));
  return keys.has(urlKey(entry.url)) || (!!entry.source_url && keys.has(urlKey(entry.source_url)));
}

/** The URL a list is added with: a deprecated entry's download URL may be a mirror that no longer updates, so its own location wins. */
export function addUrl(entry: Pick<CatalogEntry, "url" | "source_url" | "deprecated">): string {
  return entry.deprecated && entry.source_url ? entry.source_url : entry.url;
}

export type CatalogFilter = { query: string; group: string; tag: string; language: string; showDeprecated: boolean };

/** The entries matching a search and the group, tag and language chosen (`""`: any). */
export function filterCatalog(lists: CatalogEntry[], f: CatalogFilter): CatalogEntry[] {
  const q = f.query.trim().toLowerCase();
  return lists.filter((l) => {
    if (l.deprecated && !f.showDeprecated) return false;
    if (f.group && l.group !== f.group) return false;
    if (f.tag && !l.tags.includes(f.tag)) return false;
    if (f.language && !l.languages.includes(f.language)) return false;
    if (!q) return true;
    return [l.name, l.description, l.key, ...l.tags].some((s) => s.toLowerCase().includes(q));
  });
}

/** The English name of a language code (`de`: German), the code itself when unknown. */
export function languageName(code: string): string {
  try {
    return new Intl.DisplayNames(["en"], { type: "language" }).of(code) ?? code;
  } catch {
    return code;
  }
}

const ANY = "__any__";

function Select({ label, value, options, onChange }: { label: string; value: string; options: [string, string][]; onChange: (v: string) => void }) {
  return (
    <NativeSelect
      size="xs"
      label={label}
      value={value || ANY}
      data={options.map(([v, l]) => ({ value: v || ANY, label: l }))}
      onChange={(e) => onChange(e.currentTarget.value === ANY ? "" : e.currentTarget.value)}
    />
  );
}

/** Browse the catalog's block lists and add one: search, group, tag, language. */
export function ListCatalogPicker({
  opened,
  onClose,
  lists,
  onAdd,
  adding,
}: {
  opened: boolean;
  onClose: () => void;
  lists: { url: string }[];
  onAdd: (entry: CatalogEntry, trial: boolean) => void;
  adding: boolean;
}) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const catalog = useQuery({ queryKey: ["catalog-lists"], queryFn: () => unwrap(api.GET("/filtering/catalog/lists")), enabled: opened });
  const status = useQuery({ queryKey: ["catalog"], queryFn: () => unwrap(api.GET("/filtering/catalog")), enabled: opened });
  const [f, setF] = useState<CatalogFilter>({ query: "", group: "", tag: "", language: "", showDeprecated: false });
  const [trial, setTrial] = useState(false);
  const refresh = useMutation({
    mutationFn: () => unwrap(api.POST("/filtering/catalog/refresh")),
    onSuccess: (r) => {
      for (const key of ["catalog", "catalog-lists", "services"]) void qc.invalidateQueries({ queryKey: [key] });
      qc.setQueryData(["catalog"], r);
      if (r.lists.error) showError(r.lists.error);
      else showSaved(t("Catalog updated"));
    },
    onError: showError,
  });
  const entries = catalog.data?.lists ?? [];
  const shown = useMemo(() => filterCatalog(entries, f), [entries, f]);
  const lang = (code: string) => languageName(code);
  const part = status.data?.lists;
  const error = part?.error ?? status.data?.services.error;
  return (
    <Modal opened={opened} onClose={onClose} title={t("Browse lists")} size="xl">
      <Stack gap="sm">
        <Group justify="space-between" wrap="nowrap">
          <Text size="sm" c="dimmed" data-testid="catalog-status">
            {part
              ? t("Catalog updated {{date}} ({{origin}})", {
                  date: new Date(part.updated_at * 1000).toLocaleDateString(),
                  origin: part.origin === "downloaded" ? t("downloaded") : t("built in"),
                })
              : ""}
          </Text>
          {can("filtering", "modify") && (
            <Button size="compact-sm" variant="default" leftSection={<IconRefresh size={14} />} loading={refresh.isPending} onClick={() => refresh.mutate()}>
              {t("Refresh")}
            </Button>
          )}
        </Group>
        {error && (
          <Text size="sm" c="red">
            {error}
          </Text>
        )}
        <Group align="flex-end" gap="xs">
          <TextInput size="xs" label={t("Search")} leftSection={<IconSearch size={14} />} placeholder={t("Search lists")} value={f.query} onChange={(e) => setF({ ...f, query: e.currentTarget.value })} w={200} />
          <Select label={t("Group")} value={f.group} options={[["", t("All groups")], ...(catalog.data?.groups ?? []).map((g): [string, string] => [g, g])]} onChange={(group) => setF({ ...f, group })} />
          <Select label={t("Tag")} value={f.tag} options={[["", t("All tags")], ...(catalog.data?.tags ?? []).map((g): [string, string] => [g, g])]} onChange={(tag) => setF({ ...f, tag })} />
          <Select
            label={t("Language")}
            value={f.language}
            options={[["", t("All languages")], ...(catalog.data?.languages ?? []).map((c): [string, string] => [c, lang(c)])]}
            onChange={(language) => setF({ ...f, language })}
          />
          <Switch size="sm" label={t("Show deprecated")} checked={f.showDeprecated} onChange={(e) => setF({ ...f, showDeprecated: e.currentTarget.checked })} />
          <Switch size="sm" label={t("Add as trial")} checked={trial} onChange={(e) => setTrial(e.currentTarget.checked)} />
        </Group>
        <Text size="xs" c="dimmed">
          {t("{{n}} of {{total}} lists", { n: shown.length, total: entries.length })}
        </Text>
        <ScrollArea.Autosize mah="55vh">
          <Stack gap="xs">
            {shown.map((l) => {
              const added = addedLists(l, lists);
              return (
                <Card key={l.key} withBorder padding="sm" data-testid="catalog-row">
                  <Group justify="space-between" wrap="nowrap" align="flex-start">
                    <Stack gap={4} style={{ minWidth: 0 }}>
                      <Group gap="xs">
                        <Text fw={600}>{l.name}</Text>
                        {l.group && (
                          <Badge size="sm" variant="light">
                            {l.group}
                          </Badge>
                        )}
                        {l.tags.filter((tag) => !tag.startsWith("purpose:")).map((tag) =>
                          tag === "problematic" ? (
                            <Tooltip key={tag} label={t("AdGuard marks this list as possibly causing problems")}>
                              <Badge size="sm" color="orange" variant="light">
                                {tag}
                              </Badge>
                            </Tooltip>
                          ) : (
                            <Badge key={tag} size="sm" variant="outline" color="gray">
                              {tag}
                            </Badge>
                          ),
                        )}
                        {l.languages.map((c) => (
                          <Badge key={c} size="sm" variant="dot">
                            {lang(c)}
                          </Badge>
                        ))}
                        {l.deprecated && (
                          <Tooltip label={t("No longer in the registry; it may not be maintained")}>
                            <Badge size="sm" color="orange">
                              {t("Deprecated")}
                            </Badge>
                          </Tooltip>
                        )}
                      </Group>
                      {l.description && (
                        <Text size="sm" lineClamp={3}>
                          {l.description}
                        </Text>
                      )}
                      {l.deprecated && addUrl(l) !== l.url && (
                        <Text size="xs" c="dimmed" style={{ overflowWrap: "anywhere" }} data-testid="catalog-own-location">
                          {t("Deprecated: it will be added from the list's own location, {{url}}", { url: addUrl(l) })}
                        </Text>
                      )}
                      {l.homepage && (
                        <Anchor size="sm" href={l.homepage} target="_blank" rel="noopener noreferrer">
                          {t("Homepage")}
                        </Anchor>
                      )}
                    </Stack>
                    {added ? (
                      <Badge color="green">{t("Added")}</Badge>
                    ) : (
                      can("filtering", "modify") && (
                        <Button size="compact-sm" aria-label={t("Add {{name}}", { name: l.name })} loading={adding} onClick={() => onAdd(l, trial)}>
                          {t("Add")}
                        </Button>
                      )
                    )}
                  </Group>
                </Card>
              );
            })}
            {catalog.isSuccess && shown.length === 0 && (
              <Text c="dimmed" ta="center">
                {t("No lists match.")}
              </Text>
            )}
          </Stack>
        </ScrollArea.Autosize>
      </Stack>
    </Modal>
  );
}

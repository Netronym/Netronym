import { Accordion, Alert, Badge, Button, Card, Checkbox, CloseButton, Group, SimpleGrid, Stack, Text, TextInput, Tooltip, useComputedColorScheme } from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../api/client";

type Service = Schemas["ServiceInfo"];

/**
 * The icons come from the catalog (the server already drops unsafe ones); still, only plain SVG is shown.
 * The size is not touched: the `<img>` sets it, and a second `width` would break strict XML parsing.
 */
export function sanitizeSvg(svg: string): string {
  if (!svg.trimStart().startsWith("<svg") || /<script|on\w+\s*=|javascript:|<foreignObject|<style|<image|<use|href|data:|<iframe|<!ENTITY|<!DOCTYPE/i.test(svg)) return "";
  return svg;
}

/**
 * The icon as an `<img>` source. An image runs no script whatever the SVG holds. Inside an
 * image `currentColor` is black, so it is replaced by `color`. `""`: not shown.
 */
export function iconSrc(svg: string, color: string): string {
  const clean = sanitizeSvg(svg);
  if (!clean) return "";
  const withNs = /<svg[^>]*\sxmlns\s*=/.test(clean) ? clean : clean.replace(/<svg/, '<svg xmlns="http://www.w3.org/2000/svg"');
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(withNs.replaceAll("currentColor", color))}`;
}

/** The services to show: deprecated ones only while they are selected. */
export function visibleServices(list: Service[], selected: string[]): Service[] {
  const on = new Set(selected);
  return list.filter((s) => !s.deprecated || on.has(s.id));
}

/** The display name of a service category (`ai` is "AI", `social_network` "Social network"). */
export function groupLabel(group: string, t: TFunction): string {
  switch (group) {
    case "ai":
      return t("AI");
    case "cdn":
      return t("CDN");
    case "dating":
      return t("Dating");
    case "gambling":
      return t("Gambling");
    case "gaming":
      return t("Gaming");
    case "hosting":
      return t("Hosting");
    case "messenger":
      return t("Messengers");
    case "privacy":
      return t("Privacy");
    case "shopping":
      return t("Shopping");
    case "social_network":
      return t("Social networks");
    case "software":
      return t("Software");
    case "streaming":
      return t("Streaming");
    case "other":
      return t("Other");
    default: {
      const words = group.replaceAll("_", " ");
      return words.charAt(0).toUpperCase() + words.slice(1);
    }
  }
}

/** Services by category, filtered by a search, categories sorted by name. */
export function groupServices(list: Service[], query: string): [string, Service[]][] {
  const q = query.trim().toLowerCase();
  const by = new Map<string, Service[]>();
  for (const s of list) {
    if (q && !s.name.toLowerCase().includes(q) && !s.id.includes(q) && !s.group.includes(q)) continue;
    by.set(s.group, [...(by.get(s.group) ?? []), s]);
  }
  return [...by.entries()].sort(([a], [b]) => a.localeCompare(b));
}

/** Turns `ids` on or off in `selected`. */
export function toggle(selected: string[], ids: string[], on: boolean): string[] {
  const next = new Set(selected);
  for (const id of ids) {
    if (on) next.add(id);
    else next.delete(id);
  }
  return [...next].sort();
}

/**
 * Picks services to block: search, block or unblock everything shown, a whole category at once,
 * or single services.
 */
export function ServicePicker({ value, onChange, disabled }: { value: string[]; onChange: (ids: string[]) => void; disabled?: boolean }) {
  const { t } = useTranslation();
  const services = useQuery({ queryKey: ["services"], queryFn: () => unwrap(api.GET("/filtering/services")), staleTime: Infinity });
  const iconColor = useComputedColorScheme("light") === "dark" ? "#c9c9c9" : "#212529";
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string[]>([]);
  const visible = useMemo(() => visibleServices(services.data ?? [], value), [services.data, value]);
  const groups = useMemo(() => groupServices(visible, query), [visible, query]);
  const known = new Set((services.data ?? []).map((s) => s.id));
  const missing = services.isSuccess ? value.filter((id) => !known.has(id)) : [];
  const selected = new Set(value);
  const shown = groups.flatMap(([, list]) => list.map((s) => s.id));
  const searching = query.trim() !== "";
  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <TextInput leftSection={<IconSearch size={16} />} placeholder={t("Search services")} value={query} onChange={(e) => setQuery(e.currentTarget.value)} w={320} />
        <Group gap="xs">
          <Text size="sm" c="dimmed">
            {t("{{count}} of {{total}} blocked", { count: value.length, total: visible.length })}
          </Text>
          <Button size="xs" variant="light" color="red" disabled={disabled || shown.length === 0} onClick={() => onChange(toggle(value, shown, true))}>
            {searching ? t("Block shown") : t("Block all")}
          </Button>
          <Button size="xs" variant="default" disabled={disabled || shown.length === 0} onClick={() => onChange(toggle(value, shown, false))}>
            {searching ? t("Unblock shown") : t("Unblock all")}
          </Button>
        </Group>
      </Group>
      {missing.length > 0 && (
        <Alert color="orange" title={t("Not in the service catalog (they block nothing):")}>
          <Group gap="xs">
            {missing.map((id) => (
              <Badge key={id} color="orange" variant="light" rightSection={<CloseButton size="xs" aria-label={t("Remove {{id}}", { id })} disabled={disabled} onClick={() => onChange(toggle(value, [id], false))} />}>
                {id}
              </Badge>
            ))}
          </Group>
        </Alert>
      )}
      <Accordion multiple variant="separated" value={searching ? groups.map(([g]) => g) : open} onChange={setOpen}>
        {groups.map(([group, list]) => {
          const ids = list.map((s) => s.id);
          const count = ids.filter((id) => selected.has(id)).length;
          return (
            <Accordion.Item key={group} value={group}>
              <Group wrap="nowrap" gap={0} pl="md">
                <Checkbox
                  aria-label={t("Block every service in {{group}}", { group: groupLabel(group, t) })}
                  checked={count === ids.length}
                  indeterminate={count > 0 && count < ids.length}
                  disabled={disabled}
                  onChange={(e) => onChange(toggle(value, ids, e.currentTarget.checked))}
                />
                <Accordion.Control>
                  <Group gap="xs">
                    <Text fw={500}>{groupLabel(group, t)}</Text>
                    <Badge size="sm" variant="light" color={count ? "red" : "gray"}>
                      {count}/{ids.length}
                    </Badge>
                  </Group>
                </Accordion.Control>
              </Group>
              <Accordion.Panel>
                <SimpleGrid cols={{ base: 1, xs: 2, sm: 3, lg: 4 }} spacing="xs">
                  {list.map((s) => (
                    <Card key={s.id} withBorder padding="xs">
                      <Group gap="xs" wrap="nowrap">
                        <Checkbox
                          checked={selected.has(s.id)}
                          disabled={disabled}
                          aria-label={s.name}
                          onChange={(e) => onChange(toggle(value, [s.id], e.currentTarget.checked))}
                        />
                        {iconSrc(s.icon_svg, iconColor) ? (
                          <img src={iconSrc(s.icon_svg, iconColor)} width={20} height={20} alt="" style={{ flex: "none" }} />
                        ) : (
                          <span style={{ width: 20, height: 20, flex: "none" }} />
                        )}
                        <Text size="sm" lineClamp={1}>
                          {s.name}
                        </Text>
                        {s.custom && (
                          <Tooltip label={s.custom === "own" ? t("A service of your own") : s.custom === "extends" ? t("Your domains are added to the catalog's") : t("Your domains replace the catalog's")}>
                            <Badge size="xs" color="violet" data-testid="custom-badge">
                              {t("custom")}
                            </Badge>
                          </Tooltip>
                        )}
                        {s.deprecated && (
                          <Tooltip label={t("No longer in the catalog's upstream; its rules may be out of date")}>
                            <Badge size="xs" color="orange">
                              {t("deprecated")}
                            </Badge>
                          </Tooltip>
                        )}
                      </Group>
                    </Card>
                  ))}
                </SimpleGrid>
              </Accordion.Panel>
            </Accordion.Item>
          );
        })}
      </Accordion>
    </Stack>
  );
}

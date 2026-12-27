import { Accordion, Badge, Button, Card, Checkbox, Group, SimpleGrid, Stack, Text, TextInput } from "@mantine/core";
import { IconSearch } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap, type Schemas } from "../api/client";

type Service = Schemas["ServiceInfo"];

/** The icons come from the shipped HostlistsRegistry data; still, only plain SVG is shown. */
export function sanitizeSvg(svg: string): string {
  if (!svg.trimStart().startsWith("<svg") || /<script|on\w+\s*=|javascript:|<foreignObject/i.test(svg)) return "";
  return svg.replace(/<svg/, '<svg width="20" height="20"');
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
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string[]>([]);
  const groups = useMemo(() => groupServices(services.data ?? [], query), [services.data, query]);
  const selected = new Set(value);
  const shown = groups.flatMap(([, list]) => list.map((s) => s.id));
  const searching = query.trim() !== "";
  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <TextInput leftSection={<IconSearch size={16} />} placeholder={t("Search services")} value={query} onChange={(e) => setQuery(e.currentTarget.value)} w={320} />
        <Group gap="xs">
          <Text size="sm" c="dimmed">
            {t("{{count}} of {{total}} blocked", { count: value.length, total: services.data?.length ?? 0 })}
          </Text>
          <Button size="xs" variant="light" color="red" disabled={disabled || shown.length === 0} onClick={() => onChange(toggle(value, shown, true))}>
            {searching ? t("Block shown") : t("Block all")}
          </Button>
          <Button size="xs" variant="default" disabled={disabled || shown.length === 0} onClick={() => onChange(toggle(value, shown, false))}>
            {searching ? t("Unblock shown") : t("Unblock all")}
          </Button>
        </Group>
      </Group>
      <Accordion multiple variant="separated" value={searching ? groups.map(([g]) => g) : open} onChange={setOpen}>
        {groups.map(([group, list]) => {
          const ids = list.map((s) => s.id);
          const count = ids.filter((id) => selected.has(id)).length;
          return (
            <Accordion.Item key={group} value={group}>
              <Group wrap="nowrap" gap={0} pl="md">
                <Checkbox
                  aria-label={t("Block every service in {{group}}", { group: group.replaceAll("_", " ") })}
                  checked={count === ids.length}
                  indeterminate={count > 0 && count < ids.length}
                  disabled={disabled}
                  onChange={(e) => onChange(toggle(value, ids, e.currentTarget.checked))}
                />
                <Accordion.Control>
                  <Group gap="xs">
                    <Text tt="capitalize" fw={500}>
                      {group.replaceAll("_", " ")}
                    </Text>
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
                        <span style={{ width: 20, height: 20, flex: "none" }} dangerouslySetInnerHTML={{ __html: sanitizeSvg(s.icon_svg) }} />
                        <Text size="sm" lineClamp={1}>
                          {s.name}
                        </Text>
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

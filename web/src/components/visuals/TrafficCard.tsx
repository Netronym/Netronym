import { Treemap } from "@mantine/charts";
import { Alert, Anchor, ColorSwatch, Group, Paper, SegmentedControl, Table, Text, parseThemeColor, useMantineTheme } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { queryLogLink } from "../querylinks";
import { CardFrame, Empty, num, useNoMotion } from "./common";
import { trafficData } from "./shape";

type Span = "hour" | "day";
type By = "name" | "site" | "service";

/** A tile's label needs about this much room per character (12 px text), plus a margin. */
const LABEL_CHAR_PX = 7;
const LABEL_MARGIN_PX = 10;

/** One tile of the treemap. Its label is left out when the tile is too small to hold it (the tooltip still names it). */
function TrafficTile({ x, y, width, height, depth, name, color }: { x: number; y: number; width: number; height: number; depth: number; name: string; color?: string }) {
  const theme = useMantineTheme();
  const fill = color ? parseThemeColor({ color, theme }).value : "var(--mantine-color-blue-6)";
  const fits = depth >= 1 && height > 20 && width > name.length * LABEL_CHAR_PX + LABEL_MARGIN_PX;
  return (
    <g>
      <rect x={x} y={y} width={width} height={height} fill={depth >= 1 ? fill : "transparent"} stroke="var(--chart-stroke-color, var(--mantine-color-body))" strokeWidth={depth >= 1 ? 1 : 0} />
      {fits && (
        <text x={x + width / 2} y={y + height / 2} textAnchor="middle" dominantBaseline="central" fill="var(--mantine-color-white)" fontSize={12} fontFamily="var(--mantine-font-family)">
          {name}
        </text>
      )}
    </g>
  );
}

const pct = (blocked: number, queries: number) => (queries > 0 ? `${((100 * blocked) / queries).toFixed(1)}%` : "—");

/** What the network reached: tiles by name, site or service, coloured by the share that was blocked. */
export function TrafficCard({ node, compact, height }: { node?: string; compact?: boolean; height?: number }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const noMotion = useNoMotion();
  const [span, setSpan] = useState<Span>("hour");
  const [by, setBy] = useState<By>("name");
  const [table, setTable] = useState(false);
  const q = useQuery({
    queryKey: ["visual-traffic", node ?? "", span, by],
    queryFn: () => unwrap(api.GET("/stats/traffic", { params: { query: { span, by, node: node || undefined } } })),
    refetchInterval: 15_000,
  });
  const r = q.data;
  const data = useMemo(() => (r ? trafficData(r) : []), [r]);
  const legend: [string, string][] = [
    ["blue", t("under 5% blocked")],
    ["orange", t("5% to 50% blocked")],
    ["red", t("50% or more blocked")],
  ];

  let body;
  if (!r) body = null;
  else if (!r.enabled) body = <Alert color="yellow">{t("Statistics are off")}</Alert>;
  else if (data.length === 0) body = <Empty>{t("No queries in this period")}</Empty>;
  else if (table) {
    body = (
      <Table striped aria-label={t("Traffic map")}>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>{by === "service" ? t("Service") : by === "site" ? t("Site") : t("Name")}</Table.Th>
            <Table.Th ta="right">{t("Queries")}</Table.Th>
            <Table.Th ta="right">{t("Blocked")}</Table.Th>
            <Table.Th ta="right">{t("% blocked")}</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {r.tiles.map((x) => (
            <Table.Tr key={x.key}>
              <Table.Td>
                {by !== "service" && can("logs") ? (
                  <Anchor component={Link} to={queryLogLink({ name: x.key })}>
                    {x.label}
                  </Anchor>
                ) : (
                  x.label
                )}
                {x.group && <Text span size="xs" c="dimmed"> {x.group}</Text>}
              </Table.Td>
              <Table.Td ta="right">{num(x.queries)}</Table.Td>
              <Table.Td ta="right">{num(x.blocked)}</Table.Td>
              <Table.Td ta="right">{pct(x.blocked, x.queries)}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    );
  } else {
    body = (
      <Treemap
        data={data}
        height={height ?? (compact ? 520 : 420)}
        valueFormatter={num}
        treemapProps={{ isAnimationActive: !noMotion, content: (tile) => <TrafficTile {...(tile as Parameters<typeof TrafficTile>[0])} /> }}
        tooltipProps={{
          isAnimationActive: !noMotion,
          content: ({ payload }) => {
            const p = payload?.[0]?.payload as { name?: string; value?: number; blocked?: number } | undefined;
            if (!p) return null;
            return (
              <Paper px="sm" py="xs" withBorder shadow="sm" radius="md">
                <Text size="sm" fw={600}>{p.name}</Text>
                <Text size="xs">{t("{{n}} queries", { n: num(p.value ?? 0) })}</Text>
                <Text size="xs">{t("{{n}} blocked ({{share}})", { n: num(p.blocked ?? 0), share: pct(p.blocked ?? 0, p.value ?? 0) })}</Text>
              </Paper>
            );
          },
        }}
        aria-label={t("Traffic map")}
      />
    );
  }

  return (
    <CardFrame
      title={t("Traffic map")}
      compact={compact}
      loading={q.isFetching && !r}
      error={q.error}
      unreachable={r?.unreachable_nodes}
      table={r?.enabled && data.length > 0 ? { value: table, onChange: setTable } : null}
      controls={
        <Group gap="xs">
          <SegmentedControl size="xs" value={span} onChange={(v) => setSpan(v as Span)} data={[{ value: "hour", label: t("Last hour") }, { value: "day", label: t("Day") }]} />
          <SegmentedControl size="xs" value={by} onChange={(v) => setBy(v as By)} data={[{ value: "name", label: t("Names") }, { value: "site", label: t("Sites") }, { value: "service", label: t("Services") }]} />
        </Group>
      }
    >
      {body}
      {r && data.length > 0 && (
        <Group gap="md" mt="xs">
          {legend.map(([c, label]) => (
            <Group key={c} gap={6}>
              <ColorSwatch size={12} color={`var(--mantine-color-${c}-6)`} />
              <Text size="xs" c="dimmed">{label}</Text>
            </Group>
          ))}
          {(r.other.queries > 0) && <Text size="xs" c="dimmed">{t("Other: {{n}} queries", { n: num(r.other.queries) })}</Text>}
        </Group>
      )}
    </CardFrame>
  );
}

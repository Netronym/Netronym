import { MatrixChart, type MatrixChartCell } from "@mantine/charts";
import { Alert, Group, ScrollArea, SegmentedControl, Table, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { CardFrame, Empty, num, useHeatStyle } from "./common";
import { heatDomain, heatGrid, HOURS, typicalWeek, WEEKDAYS, weekdayOf, type Metric } from "./shape";

export type HeatScope = "network" | "client" | "name";

/** Queries per hour of day over the last days, for the network, one device or one name. */
export function RhythmCard({ node, scope = "network", scopeKey, compact, title }: { node?: string; scope?: HeatScope; scopeKey?: string; compact?: boolean; title?: string }) {
  const { t } = useTranslation();
  const [metric, setMetric] = useState<Metric>("queries");
  const [days, setDays] = useState("7");
  const [view, setView] = useState("days");
  const [table, setTable] = useState(false);
  const ready = scope === "network" || !!scopeKey;
  const q = useQuery({
    queryKey: ["visual-heatmap", node ?? "", scope, scopeKey ?? "", compact ? "7" : days],
    enabled: ready,
    queryFn: () => unwrap(api.GET("/stats/heatmap", { params: { query: { scope, key: scope === "network" ? undefined : scopeKey, days: compact ? 7 : Number(days), node: node || undefined } } })),
    refetchInterval: 300_000,
  });
  const style = useHeatStyle(metric === "blocked" ? "red" : "blue");
  const h = q.data;
  const typical = view === "week" && days === "30" && !compact;
  const grid = useMemo(() => (h ? (typical ? typicalWeek(h, metric) : heatGrid(h, metric)) : null), [h, metric, typical]);
  const domain = useMemo(() => heatDomain(grid?.cells.map((c) => c.value) ?? []), [grid]);
  const unit = metric === "blocked" ? t("blocked") : t("queries");
  const describe = (c: MatrixChartCell) => {
    const day = typical ? c.y : `${WEEKDAYS[weekdayOf(c.y)]} ${c.y}`;
    const what = c.value === null ? t("unknown or nothing recorded") : `${num(c.value)} ${typical ? t("{{unit}} on average", { unit }) : unit}`;
    return `${day} ${c.x}:00: ${what}`;
  };

  let body;
  if (!ready) body = <Empty>{scope === "client" ? t("Choose a device.") : t("Enter a name.")}</Empty>;
  else if (!h || !grid) body = null;
  else if (!h.enabled) body = <Alert color="yellow">{t("Statistics are off")}</Alert>;
  else {
    const total = h[metric].reduce<number>((a, v) => a + (v ?? 0), 0);
    const perHour = HOURS.map((x) => grid.cells.filter((c) => c.x === x).reduce((a, c) => a + (c.value ?? 0), 0));
    const busiest = perHour.indexOf(Math.max(...perHour));
    body = (
      <>
        {h.anonymized && <Alert color="blue" mb="xs">{t("Addresses are anonymized: this is the network {{client}}", { client: h.key ?? "" })}</Alert>}
        {total === 0 && <Empty>{t("Nothing recorded for this period.")}</Empty>}
        {table ? (
          <ScrollArea>
            <Table withColumnBorders striped aria-label={title ?? t("Rhythm")}>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{typical ? t("Weekday") : t("Day")}</Table.Th>
                  {grid.cols.map((x) => (
                    <Table.Th key={x}>{x}</Table.Th>
                  ))}
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {grid.rows.map((y) => (
                  <Table.Tr key={y}>
                    <Table.Th>{y}</Table.Th>
                    {grid.cols.map((x) => {
                      const v = grid.cells.find((c) => c.x === x && c.y === y)?.value ?? null;
                      return <Table.Td key={x}>{v === null ? "—" : num(v)}</Table.Td>;
                    })}
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </ScrollArea>
        ) : (
          <ScrollArea type="auto">
            <MatrixChart
              data={grid.cells}
              xLabels={grid.cols}
              yLabels={grid.rows}
              withXLabels
              withYLabels
              withLegend
              withTooltip
              getTooltipLabel={describe}
              getCellProps={(c) => ({ "aria-label": describe(c), role: "img" })}
              domain={domain}
              legendLabels={["0", num(domain[1])]}
              colors={style.colors}
              emptyColor={style.emptyColor}
              cellSize={compact ? 26 : 18}
              fontSize={compact ? 14 : 11}
              xLabelsRotation={0}
              xLabelsHeight={24}
              xLabelsPosition="top"
              yLabelsWidth={typical ? 50 : 90}
              aria-label={title ?? t("Rhythm")}
            />
          </ScrollArea>
        )}
        {total > 0 && (
          <Text size="sm" c="dimmed" mt="xs">
            {typical
              ? t("Busiest hour of the day on average: {{hour}}:00", { hour: HOURS[busiest] })
              : t("{{total}} {{unit}} in {{days}} days; busiest hour of the day: {{hour}}:00", { total: num(total), unit, days: h.hours / 24, hour: HOURS[busiest] })}
          </Text>
        )}
      </>
    );
  }

  return (
    <CardFrame
      title={title ?? t("Rhythm")}
      compact={compact}
      loading={q.isFetching && !h}
      error={q.error}
      unreachable={h?.unreachable_nodes}
      table={h?.enabled ? { value: table, onChange: setTable } : null}
      controls={
        <Group gap="xs">
          <SegmentedControl size="xs" value={metric} onChange={(v) => setMetric(v as Metric)} data={[{ value: "queries", label: t("Queries") }, { value: "blocked", label: t("Blocked") }]} />
          <SegmentedControl size="xs" value={days} onChange={setDays} data={[{ value: "7", label: t("7 days") }, { value: "30", label: t("30 days") }]} />
          {days === "30" && <SegmentedControl size="xs" value={view} onChange={setView} data={[{ value: "days", label: t("Days") }, { value: "week", label: t("Typical week") }]} />}
        </Group>
      }
    >
      {body}
    </CardFrame>
  );
}

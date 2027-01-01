import { MatrixChart, type MatrixChartCell } from "@mantine/charts";
import { Alert, Anchor, Group, ScrollArea, SegmentedControl, Table, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { queryLogLink } from "../querylinks";
import { CardFrame, Empty, num, useHeatStyle } from "./common";
import { heatDomain, timelineGrid, type TimelineMetric } from "./shape";

const at = (ms: number) => new Date(ms).toLocaleString();

/** What one device asked for, by domain and time: the twenty busiest domains and the rest. */
export function TimelineCard({ client, node, onShown }: { client: string; node?: string; onShown?: (shown: string) => void }) {
  const { t } = useTranslation();
  const { can } = useAuth();
  const [days, setDays] = useState("1");
  const [metric, setMetric] = useState<TimelineMetric>("queries");
  const [table, setTable] = useState(false);
  const q = useQuery({
    queryKey: ["visual-timeline", node ?? "", client, days],
    queryFn: () => unwrap(api.GET("/querylog/timeline", { params: { query: { client, days: Number(days), node: node || undefined } } })),
    refetchInterval: 60_000,
  });
  const tl = q.data;
  const shown = tl?.client;
  useEffect(() => {
    if (shown) onShown?.(shown);
  }, [shown, onShown]);
  const style = useHeatStyle(metric === "queries" ? "blue" : "red");
  const grid = useMemo(() => (tl ? timelineGrid(tl, metric, undefined, t("Other")) : null), [tl, metric, t]);
  const domain = useMemo(() => heatDomain(grid?.cells.map((c) => c.value) ?? []), [grid]);
  const unit = metric === "queries" ? t("queries") : metric === "blocked" ? t("blocked") : t("slow");
  const describe = (c: MatrixChartCell) => `${c.y}, ${c.x}: ${num(c.value ?? 0)} ${unit}`;
  const lanes = tl ? [...tl.lanes.map((lane) => ({ lane, rest: false })), ...(tl.other ? [{ lane: tl.other, rest: true }] : [])] : [];

  let body;
  if (!tl || !grid) body = null;
  else if (!tl.log_enabled) body = <Alert color="yellow">{t("The query log is off")}</Alert>;
  else {
    body = (
      <>
        {tl.anonymized && <Alert color="blue" mb="xs">{t("Addresses are anonymized: this is the network {{client}}", { client: tl.client })}</Alert>}
        {tl.truncated && tl.covered_from_ms != null && (
          <Alert color="yellow" mb="xs">{t("Only the latest 200,000 queries are shown (from {{time}})", { time: at(tl.covered_from_ms) })}</Alert>
        )}
        {tl.oldest_ms != null && tl.oldest_ms > tl.start_ms && !tl.truncated && (
          <Alert color="blue" mb="xs">{t("The query log only goes back to {{time}}", { time: at(tl.oldest_ms) })}</Alert>
        )}
        {tl.totals.total === 0 ? (
          <Empty>{t("No queries from this device in this period.")}</Empty>
        ) : table ? (
          <Table striped aria-label={t("Activity by domain")}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t("Domain")}</Table.Th>
                <Table.Th ta="right">{t("Queries")}</Table.Th>
                <Table.Th ta="right">{t("Blocked")}</Table.Th>
                <Table.Th ta="right">{t("Slow")}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {lanes.map(({ lane, rest }) => (
                <Table.Tr key={rest ? "" : lane.domain}>
                  <Table.Td>
                    {rest ? (
                      t("Other")
                    ) : can("logs") ? (
                      <Anchor component={Link} to={queryLogLink({ client: tl.client, name: lane.domain })}>
                        {lane.domain}
                      </Anchor>
                    ) : (
                      lane.domain
                    )}
                  </Table.Td>
                  <Table.Td ta="right">{num(lane.total)}</Table.Td>
                  <Table.Td ta="right">{num(lane.blocked.reduce((a, b) => a + b, 0))}</Table.Td>
                  <Table.Td ta="right">{num(lane.slow.reduce((a, b) => a + b, 0))}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        ) : (
          <>
            <ScrollArea type="auto">
              <MatrixChart
                data={grid.cells}
                xLabels={grid.cols}
                yLabels={grid.rows}
                withYLabels
                withXLabels={tl.bins <= 96}
                withTooltip
                getTooltipLabel={describe}
                getCellProps={(c) => ({ "aria-label": describe(c), role: "img" })}
                domain={domain}
                colors={style.colors}
                emptyColor={style.emptyColor}
                cellSize={tl.bins <= 96 ? 10 : 6}
                fontSize={tl.bins <= 96 ? 9 : 11}
                xLabelsHeight={40}
                yLabelsWidth={180}
                aria-label={t("Activity by domain")}
              />
            </ScrollArea>
            <Text size="xs" c="dimmed">{t("From {{from}} to {{to}}; slow is {{ms}} ms or more.", { from: at(tl.start_ms), to: at(tl.start_ms + tl.bins * tl.bin_ms), ms: tl.slow_ms })}</Text>
          </>
        )}
      </>
    );
  }

  return (
    <CardFrame
      title={t("Activity by domain")}
      loading={q.isFetching && !tl}
      error={q.error}
      table={tl?.log_enabled && tl.totals.total > 0 ? { value: table, onChange: setTable } : null}
      controls={
        <Group gap="xs">
          <SegmentedControl size="xs" value={days} onChange={setDays} data={[{ value: "1", label: t("1 day") }, { value: "3", label: t("3 days") }, { value: "7", label: t("7 days") }]} />
          <SegmentedControl size="xs" value={metric} onChange={(v) => setMetric(v as TimelineMetric)} data={[{ value: "queries", label: t("Queries") }, { value: "blocked", label: t("Blocked") }, { value: "slow", label: t("Slow") }]} />
        </Group>
      }
    >
      {body}
      {tl && tl.log_enabled && !table && tl.lanes.length > 0 && can("logs") && (
        <Group gap="sm" mt="xs">
          <Text size="xs" c="dimmed">{t("In the query log:")}</Text>
          {tl.lanes.map((l) => (
            <Anchor key={l.domain} component={Link} to={queryLogLink({ client: tl.client, name: l.domain })} size="xs">
              {l.domain}
            </Anchor>
          ))}
        </Group>
      )}
    </CardFrame>
  );
}
